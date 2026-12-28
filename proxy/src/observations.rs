//! Runtime entrypoints for canonical observations.
pub(crate) use safeyolo_observations::observations::{Application, Source, SourceIdentity};
pub use safeyolo_observations::observations::{
    Consumer, ConsumerKind, Counters, Direction, Gap, InputSpan, Layer, Limits, LossReason,
    Observation, ObservationBus, ObservationId, Point, Record, Resolution, Session, State,
    Timestamp, Transport,
};

pub(crate) fn observe(
    stream: crate::tunnels::BoxStream,
    source: std::sync::Arc<Source>,
) -> crate::tunnels::BoxStream {
    Box::new(safeyolo_observations::observations::observe(stream, source))
}

#[cfg(test)]
pub(crate) mod tests;
