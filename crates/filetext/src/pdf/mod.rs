//! Scaffold: no PDF is read.
use crate::{Left, Limits, Outcome, Why};

pub(crate) fn read(_: &[u8], _: &Limits, _: &mut Left) -> Result<Outcome, Why> {
    Err(Why::Failed)
}
