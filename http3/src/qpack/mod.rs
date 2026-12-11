use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, TryLockError,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::task::AtomicWaker;
use tokio::sync::mpsc;

#[cfg(feature = "unstable")]
pub use self::decoder::decode_stateless;
#[cfg(test)]
pub(crate) use self::stream::{DynamicTableSizeUpdate, InsertCountIncrement, InsertWithoutNameRef};
pub use self::{
    decoder::{Decoded, Decoder, DecoderError, ack_header, stream_canceled},
    encoder::{EncoderError, encode_stateless},
    field::HeaderField,
};
pub(crate) use self::{
    decoder::{FieldSectionPrefix, decode_stateless_limited},
    encoder::Encoder,
};
use crate::quic::StreamId;

mod block;
mod dynamic;
mod field;
mod parse_error;
mod static_;
mod stream;
mod vas;

mod decoder;
mod encoder;

mod prefix_int;
mod prefix_string;

#[cfg(test)]
mod tests;

#[derive(Debug)]
pub enum Error {
    Encoder(EncoderError),
    Decoder(DecoderError),
}

/// Encoder state and its instruction-queue tail, mutated under one lock.
///
/// Table insertions and their wire instructions must become visible together:
/// feedback must never observe an insertion from a partially encoded batch.
#[derive(Default)]
struct QpackEncoderState {
    encoder: Encoder,
    // Committed QPACK encoder-stream output. Insertions require an empty
    // queue. A successful encode never retracts its instructions.
    // This is the local outq boundary for the Insert Count Increment check.
    // https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.3
    pending: BytesMut,
    policy: Option<ReferencePolicy>,
}

#[derive(Clone, Copy)]
enum ReferencePolicy {
    /// Keep speculative insertions, but never transmit a section that could block.
    Prewarm,
    /// Let the dynamic table enforce the peer's limit for this stream.
    PeerLimit,
    /// A batch is already queued. Reuse known entries without adding instructions.
    KnownOnly,
}

impl QpackEncoderState {
    fn section_policy(&self) -> Option<ReferencePolicy> {
        if self.pending.is_empty() {
            return self.policy;
        }
        match self.policy? {
            ReferencePolicy::Prewarm => None,
            _ => Some(ReferencePolicy::KnownOnly),
        }
    }
}

/// Shared QPACK state for encoding a connection's initial request HEADERS.
///
/// Request tasks encode field sections; the connection driver applies peer
/// decoder-stream feedback and drains local encoder-stream instructions. Clones
/// share the same table, reference tracking and instruction queue. The default
/// Client path calls [`encode_stateless`] directly, without taking this lock.
///
/// Dynamic encoding is opt-in and starts after [`Self::configure`] applies the
/// peer's SETTINGS. By default, inserts prewarm the table and transmitted
/// sections never risk blocking. Clients may opt into the peer's allowance.
///
/// Unlike [`QpackDecoder`], encoding mutates reference tracking even on table
/// hits. These updates, feedback and queued instructions require exclusive
/// access. Each method acquires a synchronous mutex and may wait for another
/// caller; none retains a guard across an await, transport poll or driver wakeup.
/// Callers perform I/O and wake the driver only after the method returns.
///
/// See [RFC 9204, Sections 2.1.2 and 2.1.4](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2).
#[derive(Clone, Default)]
pub(crate) struct QpackEncoder {
    state: Arc<Mutex<QpackEncoderState>>,
}

#[derive(Debug)]
pub(crate) enum QpackEncoderError {
    Encoder(EncoderError),
    Poisoned,
}

impl std::fmt::Display for QpackEncoderError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Encoder(error) => error.fmt(formatter),
            Self::Poisoned => formatter.write_str("QPACK encoder state is poisoned"),
        }
    }
}

impl From<EncoderError> for QpackEncoderError {
    fn from(error: EncoderError) -> Self {
        Self::Encoder(error)
    }
}

impl QpackEncoder {
    fn lock(&self) -> Result<MutexGuard<'_, QpackEncoderState>, QpackEncoderError> {
        self.state.lock().map_err(|_| QpackEncoderError::Poisoned)
    }

    /// Checks whether the request can use the dynamic table.
    ///
    /// This is a snapshot, not a reservation: another request can queue output
    /// before [`Self::encode`] runs, so that method checks the state again. An
    /// earlier batch may still be held by the driver or transport.
    ///
    /// Returns an error if the encoder mutex is poisoned.
    pub(crate) fn ready(&self) -> Result<bool, QpackEncoderError> {
        Ok(self.lock()?.section_policy().is_some())
    }

    /// Initializes dynamic encoding after the first peer SETTINGS is accepted.
    ///
    /// `max_table_capacity` is the peer's advertised maximum, used for Required
    /// Insert Count wrapping; `capacity` is the locally chosen value within that
    /// maximum. A zero capacity is a no-op, not a runtime disable operation.
    /// `blocked_streams` is the peer's actual limit when opted in. `None`
    /// selects conservative prewarming, distinct from a peer limit of zero.
    /// The driver takes the queued capacity instruction before insertions can
    /// be generated; later batches must follow it on the encoder stream. This
    /// method does not send bytes or wake the driver.
    ///
    /// Returns an error for invalid capacity settings or a poisoned mutex; the
    /// caller must terminate the connection rather than retry initialization.
    ///
    /// See [RFC 9204, Sections 3.2.3](https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.3)
    /// and [4.5.1.1](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.1.1).
    pub(crate) fn configure(
        &self,
        max_table_capacity: usize,
        capacity: usize,
        blocked_streams: Option<u64>,
    ) -> Result<(), QpackEncoderError> {
        if capacity == 0 {
            return Ok(());
        }

        let mut state = self.lock()?;
        let QpackEncoderState {
            encoder,
            pending,
            policy,
        } = &mut *state;
        // Prewarming uses a private slot while staging a single section.
        // Its speculative references never reach the acknowledgment queue.
        encoder.configure(
            pending,
            max_table_capacity,
            capacity,
            blocked_streams.unwrap_or(1),
        )?;
        *policy = Some(match blocked_streams {
            Some(_) => ReferencePolicy::PeerLimit,
            None => ReferencePolicy::Prewarm,
        });
        Ok(())
    }

    /// Appends an initial request field section and commits encoder instructions.
    ///
    /// The caller checks the peer's field-section size limit before calling.
    /// Cloned `fields` must yield the same fields for conservative fallback.
    ///
    /// Returns `true` when instructions were queued and the caller should wake
    /// the driver. `false` does not imply stateless output: an acknowledged table
    /// hit can produce a dynamic section without new instructions. Once this
    /// method succeeds, a canceled HEADERS write must not roll back references;
    /// the peer may already have received bytes and can still acknowledge them.
    ///
    /// On encoding or lock failure, discard the field-section output and close
    /// the connection with a local error. Table mutations are not transactional;
    /// this state must not be reused after an error.
    pub(crate) fn encode<'a, T, H>(
        &self,
        stream_id: StreamId,
        block: &mut BytesMut,
        fields: T,
    ) -> Result<bool, QpackEncoderError>
    where
        T: IntoIterator<Item = H> + Clone,
        H: AsRef<HeaderField<'a>>,
    {
        let mut state = self.lock()?;
        let Some(section_policy) = state.section_policy() else {
            drop(state);
            encode_stateless(block, fields)?;
            return Ok(false);
        };

        let QpackEncoderState {
            encoder,
            pending,
            policy,
        } = &mut *state;
        let queued = pending.len();
        if let Err(error) = encoder.encode_with_policy(
            stream_id.into_inner(),
            block,
            pending,
            fields,
            section_policy,
        ) {
            // Keep previously committed output. The caller closes the connection
            // because table mutations from this failed batch cannot be undone.
            pending.truncate(queued);
            *policy = None;
            return Err(error.into());
        }
        Ok(pending.len() != queued)
    }

    /// Transfers the next instruction batch to the connection driver.
    ///
    /// Returns `None` when no new output is queued, otherwise a non-empty batch.
    /// The sole driver must finish and drop the previous batch before taking
    /// another. Across [`Poll::Pending`], it must retain any unsent suffix.
    /// Dropping a consumed batch releases its shared storage reference. Taking
    /// a batch releases the mutex before I/O and allows request tasks to queue
    /// the next batch.
    /// The returned bytes remain committed, non-retractable encoder-stream
    /// output; taking them is not evidence that the peer has received them.
    ///
    /// Returns an error if the encoder mutex is poisoned.
    pub(crate) fn take_pending_instructions(&self) -> Result<Option<Bytes>, QpackEncoderError> {
        let mut state = self.lock()?;
        // Even an empty split can share the allocation and prevent the queue
        // from reclaiming its consumed prefix. Do not create that extra handle.
        if state.pending.is_empty() {
            return Ok(None);
        }
        Ok(Some(state.pending.split().freeze()))
    }

    /// Applies complete instructions from the peer's QPACK decoder stream.
    ///
    /// `read.clone()` must provide an independent cursor over the same buffered
    /// bytes. A trailing partial instruction stays unread for the next call;
    /// complete instructions advance reference tracking and Known Received Count.
    ///
    /// Invalid feedback is a peer QPACK decoder-stream error; a poisoned mutex
    /// is a local error. Earlier applied instructions are not rolled back on
    /// failure, and the driver must close the connection in either case.
    ///
    /// See [RFC 9204, Section 4.4](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4).
    pub(crate) fn on_decoder_recv_buffered<R: Buf + Clone>(
        &self,
        read: &mut R,
    ) -> Result<(), QpackEncoderError> {
        self.lock()?.encoder.on_decoder_recv_buffered(read)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn has_acknowledged_all_insertions(&self) -> Result<bool, QpackEncoderError> {
        Ok(self.lock()?.encoder.has_acknowledged_all_insertions())
    }
}

impl std::error::Error for Error {}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Encoder(e) => write!(f, "Encoder {}", e),
            Error::Decoder(e) => write!(f, "Decoder {}", e),
        }
    }
}

/// Event emitted by request streams for QPACK decoder work.
#[derive(Debug)]
pub(crate) enum QpackEvent {
    HeaderAck(StreamId),
    StreamCancel(StreamId),
    RegisterBlocked {
        stream_id: StreamId,
        required_ref: usize,
        waker: Waker,
    },
    ReleaseBlocked {
        stream_id: StreamId,
        required_ref: usize,
    },
    DecoderAccessWaker(Waker),
}

/// Tracks blocked field sections in the connection driver.
///
/// Entries are ordered by Required Insert Count, allowing an encoder-stream
/// update to wake only newly decodable streams. Driver ownership avoids a shared
/// registry lock in request polling and drop paths.
pub(crate) struct BlockedStreamRegistry {
    max_blocked_streams: u64,
    insert_count: usize,
    streams: BTreeMap<(usize, StreamId), Waker>,
}

impl BlockedStreamRegistry {
    pub(crate) fn new(max_blocked_streams: u64) -> Self {
        Self {
            max_blocked_streams,
            insert_count: 0,
            streams: BTreeMap::new(),
        }
    }

    /// Registers a field section that is waiting for dynamic table entries.
    ///
    /// Repeated polls update the stored waker without using another slot. If the
    /// encoder update arrives first, registration sees the current Insert Count
    /// and wakes the task immediately.
    ///
    /// When the peer exceeds the advertised limit, the unregistered waker is
    /// returned so the connection driver can publish the error before waking it.
    ///
    /// See [RFC 9204, Section 2.1.2](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2)
    /// and [Section 2.2.1](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1).
    pub(crate) fn register(
        &mut self,
        stream_id: StreamId,
        required_ref: usize,
        waker: Waker,
    ) -> Result<(), Waker> {
        if required_ref <= self.insert_count {
            waker.wake();
            return Ok(());
        }

        let key = (required_ref, stream_id);
        if let Some(registered) = self.streams.get_mut(&key) {
            if !registered.will_wake(&waker) {
                *registered = waker;
            }
            return Ok(());
        }

        let limit_reached = match u64::try_from(self.streams.len()) {
            Ok(blocked_streams) => blocked_streams >= self.max_blocked_streams,
            Err(_) => true,
        };
        if limit_reached {
            // The driver publishes the connection error before waking this
            // task. Waking here would let it observe an unfinished error state.
            return Err(waker);
        }

        self.streams.insert(key, waker);
        Ok(())
    }

    /// Removes a field section after it decodes or its stream is abandoned.
    ///
    /// See [RFC 9204, Section 2.2.1](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1).
    pub(crate) fn release(&mut self, stream_id: StreamId, required_ref: usize) {
        self.streams.remove(&(required_ref, stream_id));
    }

    /// Advances the decoder Insert Count and wakes every newly decodable stream.
    ///
    /// A stream stops counting as blocked as soon as the decoder has all its
    /// referenced entries. The request task does not need to poll first.
    ///
    /// See [RFC 9204, Section 2.2.1](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1).
    pub(crate) fn update_insert_count(&mut self, insert_count: usize) {
        if insert_count <= self.insert_count {
            return;
        }
        self.insert_count = insert_count;

        while self
            .streams
            .first_key_value()
            .is_some_and(|(&(required_ref, _), _)| required_ref <= insert_count)
        {
            if let Some((_, waker)) = self.streams.pop_first() {
                waker.wake();
            }
        }
    }

    /// Wakes and removes all blocked streams after a connection-level error.
    pub(crate) fn wake_all(&mut self) {
        while let Some((_, waker)) = self.streams.pop_first() {
            waker.wake();
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.streams.len()
    }
}

// Caps decoder instructions waiting for the client driver, so an idle driver
// does not flush them in one burst: nghttp3 rejects more than 4 KiB of
// decoder-stream input between its own field-section encodes. 256 short
// instructions stay near 1 KiB. Written bytes held back by flow control are not
// counted: response decoding must not wait for send credit.
// https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
pub(crate) const MAX_QUEUED_DECODER_INSTRUCTIONS: usize = 256;

/// Returns whether a field section declares a nonzero Required Insert Count.
///
/// A blocked section keeps its parsed `prefix` and no longer holds the prefix
/// bytes. Otherwise the count is the first 8-bit prefixed integer, so zero is a
/// zero byte. https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.1.1
pub(crate) fn references_dynamic_table<T: Buf>(
    prefix: Option<&FieldSectionPrefix>,
    field_section: &T,
) -> bool {
    match prefix {
        Some(prefix) => prefix.references_dynamic_table(),
        None => field_section.chunk().first().is_some_and(|&byte| byte != 0),
    }
}

struct QpackDecoderInner {
    decoder: RwLock<Decoder>,
    decoder_dynamic_table: bool,
    allows_blocking: bool,
    max_encoded_string_size: usize,
    decoder_events_send: mpsc::UnboundedSender<QpackEvent>,
    /// Section Acknowledgments and Stream Cancellations not yet written by the driver.
    queued_instructions: AtomicUsize,
    /// Whether decoding pauses at [`MAX_QUEUED_DECODER_INSTRUCTIONS`].
    instruction_bound: bool,
    /// Connection-driver waker used while a request holds a read guard.
    write_waker: AtomicWaker,
}

/// Shared QPACK decoder state for a single HTTP/3 connection.
///
/// Request tasks use read guards to decode field sections. The connection driver
/// takes a write guard for dynamic table updates and resumes when active readers
/// release their guards. With the instruction bound, requests stop decoding
/// while too many decoder instructions wait for the driver to write them.
#[derive(Clone)]
pub(crate) struct QpackDecoder(Arc<QpackDecoderInner>);

impl QpackDecoder {
    /// Creates the connection's shared decoder.
    ///
    /// `decoder_events_send` carries decoder-stream work and request wakers to
    /// the connection driver.
    #[inline(always)]
    pub(crate) fn new(
        decoder: Decoder,
        decoder_events_send: mpsc::UnboundedSender<QpackEvent>,
    ) -> Self {
        Self::build(decoder, decoder_events_send, false)
    }

    /// Like [`Self::new`], but dynamic field sections pause while
    /// [`MAX_QUEUED_DECODER_INSTRUCTIONS`] instructions are queued for the driver.
    pub(crate) fn with_instruction_bound(
        decoder: Decoder,
        decoder_events_send: mpsc::UnboundedSender<QpackEvent>,
    ) -> Self {
        Self::build(decoder, decoder_events_send, true)
    }

    fn build(
        decoder: Decoder,
        decoder_events_send: mpsc::UnboundedSender<QpackEvent>,
        instruction_bound: bool,
    ) -> Self {
        QpackDecoder(Arc::new(QpackDecoderInner {
            decoder_dynamic_table: decoder.dynamic_table_enabled(),
            allows_blocking: decoder.max_blocked_streams() != 0,
            max_encoded_string_size: decoder.max_encoded_string_size(),
            decoder: RwLock::new(decoder),
            decoder_events_send,
            queued_instructions: AtomicUsize::new(0),
            instruction_bound,
            write_waker: AtomicWaker::new(),
        }))
    }

    /// Returns whether the peer is permitted to use dynamic table references.
    ///
    /// This is fixed from the advertised maximum table capacity when the
    /// connection is created. It does not indicate whether the table currently
    /// contains entries or whether its current capacity was later reduced to zero.
    ///
    /// See [RFC 9204, Section 3.2.3](https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.3).
    pub(crate) fn dynamic_table_enabled(&self) -> bool {
        self.0.decoder_dynamic_table
    }

    /// Queues a blocked field section for the connection driver.
    ///
    /// The driver owns blocked-stream accounting and wakes the request when its
    /// Required Insert Count is available. A delayed registration is compared
    /// with the current Insert Count, so an earlier encoder update cannot leave
    /// the request asleep.
    ///
    /// See [RFC 9204, Section 2.1.2](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2)
    /// and [Section 2.2.1](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1).
    pub(crate) fn queue_blocked_stream(
        &self,
        stream_id: StreamId,
        required_ref: usize,
        waker: &Waker,
    ) -> Result<(), DecoderError> {
        // A zero advertised limit leaves no legal blocked field section to
        // register. Reject it synchronously; this also avoids waiting for a
        // connection driver while a sequential server resolves the request.
        if !self.0.allows_blocking {
            return Err(DecoderError::TooManyBlockedStreams);
        }

        self.0
            .decoder_events_send
            .send(QpackEvent::RegisterBlocked {
                stream_id,
                required_ref,
                waker: waker.clone(),
            })
            .map_err(|_| DecoderError::Internal("QPACK decoder event channel is closed"))?;
        #[cfg(feature = "tracing")]
        tracing::debug!(
            stream_id = ?stream_id,
            required_ref,
            "queued blocked QPACK field section"
        );
        Ok(())
    }

    /// Queues removal of a blocked field section from the driver registry.
    ///
    /// An encoder-stream update may release the entry before the request runs
    /// again, so removal is idempotent.
    ///
    /// See [RFC 9204, Section 2.2.1](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1).
    pub(crate) fn release_blocked_stream(&self, stream_id: StreamId, required_ref: usize) -> bool {
        let queued = self
            .0
            .decoder_events_send
            .send(QpackEvent::ReleaseBlocked {
                stream_id,
                required_ref,
            })
            .is_ok();
        #[cfg(feature = "tracing")]
        if queued {
            tracing::debug!(
                stream_id = ?stream_id,
                required_ref,
                "queued blocked QPACK field section release"
            );
        }
        queued
    }

    /// Queues a Section Acknowledgment for the connection driver to send.
    ///
    /// The caller uses this after successfully processing a field section whose
    /// Required Insert Count is non-zero. The driver serializes the instruction
    /// onto the connection's QPACK decoder stream.
    ///
    /// See [RFC 9204, Section 4.4.1](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1).
    pub(crate) fn queue_section_acknowledgment(
        &self,
        stream_id: StreamId,
    ) -> Result<(), DecoderError> {
        if !self.queue_instruction(QpackEvent::HeaderAck(stream_id)) {
            return Err(DecoderError::Internal(
                "QPACK decoder event channel is closed",
            ));
        }
        #[cfg(feature = "tracing")]
        tracing::debug!(
            stream_id = ?stream_id,
            "queued QPACK section acknowledgment"
        );
        Ok(())
    }

    /// Queues a Stream Cancellation for the connection driver to send.
    ///
    /// This is used when a request stream is reset or its remaining field
    /// sections are no longer being read. Returns `true` when the event was
    /// accepted by the driver channel.
    ///
    /// See [RFC 9204, Section 4.4.2](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2).
    pub(crate) fn queue_stream_cancellation(&self, stream_id: StreamId) -> bool {
        let queued = self.queue_instruction(QpackEvent::StreamCancel(stream_id));
        #[cfg(feature = "tracing")]
        if queued {
            tracing::debug!(
                stream_id = ?stream_id,
                "queued QPACK stream cancellation"
            );
        }
        queued
    }

    #[cfg(test)]
    pub(crate) fn instruction_bound(&self) -> bool {
        self.0.instruction_bound
    }

    /// Writes a queued Section Acknowledgment to the decoder stream buffer.
    ///
    /// Only the connection driver calls this, in queue order. Writing releases
    /// the instruction from the bound that pauses field-section decoding.
    pub(crate) fn write_section_acknowledgment<W: BufMut>(
        &self,
        stream_id: StreamId,
        write: &mut W,
    ) {
        ack_header(stream_id.into_inner(), write);
        self.release_instruction();
    }

    /// Writes a queued Stream Cancellation to the decoder stream buffer.
    ///
    /// Like [`Self::write_section_acknowledgment`], this releases the instruction.
    pub(crate) fn write_stream_cancellation<W: BufMut>(&self, stream_id: StreamId, write: &mut W) {
        stream_canceled(stream_id.into_inner(), write);
        self.release_instruction();
    }

    /// Sends a decoder instruction and counts it until the driver writes it.
    fn queue_instruction(&self, event: QpackEvent) -> bool {
        // Count first: the driver can write the instruction before `send` returns.
        self.0.queued_instructions.fetch_add(1, Ordering::Relaxed);
        let queued = self.0.decoder_events_send.send(event).is_ok();
        if !queued {
            self.release_instruction();
        }
        queued
    }

    fn release_instruction(&self) {
        // Every released instruction was counted first. Saturate anyway, so a
        // mismatch cannot pause decoding for the rest of the connection.
        let _ =
            self.0
                .queued_instructions
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                    count.checked_sub(1)
                });
    }

    /// Queues a request waker that the driver wakes when it reaches this event.
    fn queue_decoder_waiter(&self, cx: &mut Context<'_>) -> Result<(), DecoderError> {
        self.0
            .decoder_events_send
            .send(QpackEvent::DecoderAccessWaker(cx.waker().clone()))
            .map_err(|_| DecoderError::Internal("QPACK decoder event channel is closed"))
    }

    /// Applies instructions received on the peer QPACK encoder stream.
    ///
    /// Updating the dynamic table requires exclusive decoder access. If a request
    /// holds a read guard, the connection driver registers its waker and returns
    /// [`Poll::Pending`]. It retries the lock after registration in case the last
    /// reader finished in between.
    pub(crate) fn poll_on_recv_encoder<R: Buf + Clone, W: BufMut>(
        &self,
        cx: &mut Context<'_>,
        read: &mut R,
        write: &mut W,
    ) -> Poll<Result<usize, DecoderError>> {
        match self.0.decoder.try_write() {
            Ok(mut decoder) => return Poll::Ready(decoder.on_encoder_recv_buffered(read, write)),
            Err(TryLockError::WouldBlock) => {}
            _ => {
                return Poll::Ready(Err(DecoderError::Internal(
                    "QPACK decoder lock is poisoned",
                )));
            }
        }

        // The last reader may finish between the first attempt and registration.
        self.0.write_waker.register(cx.waker());

        match self.0.decoder.try_write() {
            Ok(mut decoder) => Poll::Ready(decoder.on_encoder_recv_buffered(read, write)),
            Err(TryLockError::WouldBlock) => Poll::Pending,
            _ => Poll::Ready(Err(DecoderError::Internal(
                "QPACK decoder lock is poisoned",
            ))),
        }
    }

    /// Releases a decode guard and wakes a driver waiting to update the table.
    fn finish_decode(
        &self,
        decoder: RwLockReadGuard<'_, Decoder>,
        decoded: Result<Decoded, DecoderError>,
    ) -> Poll<Result<Decoded, DecoderError>> {
        // A driver blocked in poll_on_recv_encoder can continue after the guard drops.
        drop(decoder);
        self.0.write_waker.wake();
        Poll::Ready(decoded)
    }

    /// Decodes one QPACK field section.
    ///
    /// When dynamic table support is disabled, decoding needs no shared table or
    /// lock. Otherwise, request tasks take read guards and may decode concurrently.
    ///
    /// [`DecoderError::MissingRefs`] contains the Required Insert Count used to
    /// register the request with the connection driver. A direct [`Poll::Pending`]
    /// means that the driver currently holds the write lock or has not yet written
    /// enough queued decoder instructions; the driver wakes the request in both cases.
    ///
    /// See [RFC 9204, Section 2.2.1](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1).
    pub(crate) fn poll_decode_field_section<T: Buf>(
        &self,
        cx: &mut Context<'_>,
        field_section: &mut T,
        max_field_section_size: u64,
        prefix: &mut Option<FieldSectionPrefix>,
    ) -> Poll<Result<Decoded, DecoderError>> {
        if !self.0.decoder_dynamic_table {
            return Poll::Ready(decode_stateless_limited(
                field_section,
                max_field_section_size,
                self.0.max_encoded_string_size,
            ));
        }

        // Only sections with dynamic references queue a Section Acknowledgment.
        // The driver wakes this request after writing the instructions before it.
        // https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.1
        if self.0.instruction_bound
            && references_dynamic_table(prefix.as_ref(), field_section)
            && self.0.queued_instructions.load(Ordering::Relaxed) >= MAX_QUEUED_DECODER_INSTRUCTIONS
        {
            self.queue_decoder_waiter(cx)?;
            #[cfg(feature = "tracing")]
            tracing::debug!("queued QPACK decoder waiter for decoder instructions");
            return Poll::Pending;
        }

        match self.0.decoder.try_read() {
            Ok(decoder) => {
                let decoded =
                    decoder.decode_header_limited(field_section, max_field_section_size, prefix);
                return self.finish_decode(decoder, decoded);
            }
            Err(TryLockError::WouldBlock) => {}
            _ => {
                return Poll::Ready(Err(DecoderError::Internal(
                    "QPACK decoder lock is poisoned",
                )));
            }
        }

        // Register before retrying; the writer drains this queue after its update.
        self.queue_decoder_waiter(cx)?;
        #[cfg(feature = "tracing")]
        tracing::debug!("queued QPACK decoder waiter for decoder write lock");

        match self.0.decoder.try_read() {
            Ok(decoder) => {
                let decoded =
                    decoder.decode_header_limited(field_section, max_field_section_size, prefix);
                self.finish_decode(decoder, decoded)
            }
            Err(TryLockError::WouldBlock) => Poll::Pending,
            _ => Poll::Ready(Err(DecoderError::Internal(
                "QPACK decoder lock is poisoned",
            ))),
        }
    }
}

#[cfg(test)]
mod shared_encoder_tests {
    use std::io::Cursor;

    use bytes::BytesMut;

    use super::{
        HeaderField, QpackEncoder,
        block::{HeaderPrefix, Indexed, LiteralWithNameRef},
        stream::{DynamicTableSizeUpdate, InsertCountIncrement},
    };
    use crate::quic::StreamId;

    #[test]
    fn dynamic_encoder_waits_for_settings_instructions_to_drain() {
        let encoder = QpackEncoder::default();
        assert!(encoder.take_pending_instructions().unwrap().is_none());
        encoder.configure(256, 256, None).unwrap();

        let mut stateless = BytesMut::new();
        encoder
            .encode(
                StreamId(0),
                &mut stateless,
                [HeaderField::borrowed(b"custom", b"value", false)],
            )
            .unwrap();
        assert_eq!(
            HeaderPrefix::decode(&mut Cursor::new(stateless.freeze()))
                .unwrap()
                .get(0, 0),
            Ok((0, 0))
        );

        let capacity = encoder.lock().unwrap().pending.capacity();
        let mut instructions = Cursor::new(encoder.take_pending_instructions().unwrap().unwrap());
        assert_eq!(
            DynamicTableSizeUpdate::decode(&mut instructions),
            Ok(Some(DynamicTableSizeUpdate(256)))
        );
        assert!(encoder.take_pending_instructions().unwrap().is_none());
        // Taking an empty queue must not keep an extra shared view alive after
        // the driver releases its batch, otherwise this prefix is not reusable.
        drop(instructions);
        assert!(encoder.lock().unwrap().pending.try_reclaim(capacity));

        let mut prewarm = BytesMut::new();
        let encoder_instructions_queued = encoder
            .encode(
                StreamId(0),
                &mut prewarm,
                [HeaderField::borrowed(b"custom", b"value", false)],
            )
            .unwrap();
        assert!(encoder_instructions_queued);
        assert_eq!(
            HeaderPrefix::decode(&mut Cursor::new(prewarm.freeze()))
                .unwrap()
                .get(0, 256),
            Ok((0, 0))
        );

        let _instructions = encoder.take_pending_instructions().unwrap().unwrap();
        let mut increment = Vec::new();
        InsertCountIncrement(1).encode(&mut increment);
        encoder
            .on_decoder_recv_buffered(&mut Cursor::new(increment))
            .unwrap();

        let mut dynamic = BytesMut::new();
        let encoder_instructions_queued = encoder
            .encode(
                StreamId(4),
                &mut dynamic,
                [HeaderField::borrowed(b"custom", b"value", false)],
            )
            .unwrap();
        assert!(!encoder_instructions_queued);
        assert_eq!(
            HeaderPrefix::decode(&mut Cursor::new(dynamic.freeze()))
                .unwrap()
                .get(1, 256),
            Ok((1, 1))
        );
    }

    fn section(encoder: &QpackEncoder, id: u64, fields: &[HeaderField<'_>]) -> BytesMut {
        let mut block = BytesMut::new();
        encoder.encode(StreamId(id), &mut block, fields).unwrap();
        block
    }

    #[test]
    fn prewarm_fallback_keeps_earlier_section_on_same_stream() {
        let encoder = QpackEncoder::default();
        encoder.configure(256, 256, None).unwrap();
        encoder.take_pending_instructions().unwrap();
        let known = HeaderField::new("x", "known");
        assert_eq!(section(&encoder, 0, std::slice::from_ref(&known))[0], 0);
        encoder.take_pending_instructions().unwrap();
        encoder.on_decoder_recv_buffered(&mut &[1][..]).unwrap();
        assert_eq!(section(&encoder, 4, std::slice::from_ref(&known))[0], 2);
        assert_eq!(
            section(&encoder, 4, &[known, HeaderField::new("y", "new")])[0],
            0
        );
        assert!(encoder.take_pending_instructions().unwrap().is_some());
        encoder.on_decoder_recv_buffered(&mut &[0x84][..]).unwrap();
        assert!(!encoder.has_acknowledged_all_insertions().unwrap());
    }

    fn peer_limit(limit: u64) -> QpackEncoder {
        let encoder = QpackEncoder::default();
        encoder.configure(256, 256, Some(limit)).unwrap();
        encoder.take_pending_instructions().unwrap().unwrap();
        encoder
    }

    #[test]
    fn zero_peer_limit_skips_insertions() {
        let encoder = peer_limit(0);
        for id in [0, 4] {
            let block = section(&encoder, id, &[HeaderField::new("x", "repeat")]);
            assert_eq!(block[0], 0);
            assert!(encoder.take_pending_instructions().unwrap().is_none());
        }
    }

    #[test]
    fn pending_batch_and_exhausted_limit_keep_known_references() {
        let encoder = peer_limit(1);
        let known = HeaderField::new("x", "first");
        let new = HeaderField::new("x", "second");
        assert_eq!(section(&encoder, 0, std::slice::from_ref(&known))[0], 2);
        encoder.take_pending_instructions().unwrap().unwrap();
        // The increment frees the slot but leaves stream 0 awaiting its ACK.
        encoder.on_decoder_recv_buffered(&mut &[1][..]).unwrap();
        assert_eq!(section(&encoder, 4, std::slice::from_ref(&new))[0], 3);

        let fields = [
            known,
            new,
            HeaderField::new("x", "secret").with_sensitive(true),
        ];
        for id in [8, 12] {
            // Stream 8 sees the pending batch. Stream 12 sees an empty queue
            // but stream 4 still occupies the only blocked-stream slot.
            let other = encoder.clone();
            assert!(other.ready().unwrap());
            let mut block = BytesMut::new();
            assert!(!other.encode(StreamId(id), &mut block, &fields).unwrap());
            assert_eq!(
                HeaderPrefix::decode(&mut block).unwrap().get(2, 256),
                Ok((1, 2))
            );
            assert_eq!(Indexed::decode(&mut block), Ok(Indexed::Dynamic(1)));
            assert_eq!(
                LiteralWithNameRef::decode(&mut block),
                Ok(LiteralWithNameRef::new_dynamic(1, "second"))
            );
            assert_eq!(
                LiteralWithNameRef::decode(&mut block),
                Ok(LiteralWithNameRef::new_dynamic(1, "secret").with_never_indexed())
            );
            assert!(block.is_empty());
            assert_eq!(
                encoder.take_pending_instructions().unwrap().is_some(),
                id == 8
            );
        }
        encoder
            .on_decoder_recv_buffered(&mut &[0x80, 0x84, 0x88, 0x8c][..])
            .unwrap();
        assert!(encoder.has_acknowledged_all_insertions().unwrap());
        assert_eq!(
            section(&encoder, 16, &[HeaderField::new("y", "third")])[0],
            4
        );
    }

    #[test]
    fn same_stream_shares_one_slot_until_last_risk_is_released() {
        let encoder = peer_limit(1);
        for (value, ric) in [("first", 2), ("second", 3)] {
            assert_eq!(
                section(&encoder, 0, &[HeaderField::new("x", value)])[0],
                ric
            );
            encoder.take_pending_instructions().unwrap().unwrap();
        }
        encoder.on_decoder_recv_buffered(&mut &[0x80][..]).unwrap();
        let third = [HeaderField::new("y", "third")];
        assert_eq!(section(&encoder, 4, &third)[0], 0);
        assert!(encoder.take_pending_instructions().unwrap().is_none());
        encoder.on_decoder_recv_buffered(&mut &[0x40][..]).unwrap();
        assert!(!encoder.has_acknowledged_all_insertions().unwrap());
        assert_eq!(section(&encoder, 8, &third)[0], 4);
    }

    #[test]
    fn queued_insertions_do_not_grow_even_with_spare_slots() {
        let encoder = peer_limit(2);
        let fields = [HeaderField::new("x", "first")];
        assert_eq!(section(&encoder, 0, &fields)[0], 2);
        let queued = encoder.lock().unwrap().pending.clone();
        let other = [HeaderField::new("y", "second")];
        assert_eq!(section(&encoder, 4, &other)[0], 0);
        assert_eq!(
            encoder.take_pending_instructions().unwrap().unwrap(),
            queued
        );
        assert_eq!(section(&encoder, 8, &other)[0], 3);
        encoder.take_pending_instructions().unwrap().unwrap();
        assert_eq!(section(&encoder, 12, &fields)[0], 0);
    }

    #[test]
    fn invalid_feedback_stops_before_trailing_ack_and_preserves_slot() {
        for invalid in [0x84, 0x00, 0x02] {
            let encoder = peer_limit(1);
            let fields = [HeaderField::new("x", "first")];
            assert_eq!(section(&encoder, 0, &fields)[0], 2);
            encoder.take_pending_instructions().unwrap().unwrap();
            let bytes = [invalid, 0x80];
            let mut feedback = bytes.as_slice();
            assert!(encoder.on_decoder_recv_buffered(&mut feedback).is_err());
            assert_eq!(feedback, &[0x80]);
            assert!(!encoder.has_acknowledged_all_insertions().unwrap());
            // Inspect the state directly after rejection. A live connection
            // terminates instead of processing the remaining instruction.
            assert_eq!(section(&encoder, 4, &fields)[0], 0);
            encoder.on_decoder_recv_buffered(&mut feedback).unwrap();
            assert!(encoder.has_acknowledged_all_insertions().unwrap());
        }
    }
}
