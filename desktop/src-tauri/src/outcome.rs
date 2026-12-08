//! Turns the CLI exit code and summary into the verdict shown by the UI.

use serde::Serialize;

use crate::SummaryDto;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Stopped,
    Failed,
    Incomplete,
    ActionRequired,
    ReviewNeeded,
    Clean,
}

/// `Clean` needs positive proof: exit code 0 and a received summary.
pub(crate) fn outcome(
    exit_code: Option<i32>,
    stopped: bool,
    summary: Option<&SummaryDto>,
) -> Outcome {
    if stopped {
        return Outcome::Stopped;
    }
    let (Some(code), Some(summary)) = (exit_code, summary) else {
        return Outcome::Failed;
    };
    match code {
        2 => Outcome::Incomplete,
        1 => Outcome::ActionRequired,
        3 => Outcome::ReviewNeeded,
        0 if summary.hard_blocks + summary.blocks > 0 => Outcome::ActionRequired,
        0 if summary.warns > 0 => Outcome::ReviewNeeded,
        0 => Outcome::Clean,
        _ => Outcome::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_only_for_exit_zero_with_summary() {
        let empty = SummaryDto::default();
        let warns = SummaryDto {
            warns: 2,
            ..SummaryDto::default()
        };
        let s = Some(&empty);
        assert_eq!(outcome(Some(0), false, s), Outcome::Clean);
        assert_eq!(outcome(Some(0), false, None), Outcome::Failed);
        assert_eq!(outcome(None, false, s), Outcome::Failed);
        assert_eq!(outcome(Some(101), false, s), Outcome::Failed);
        assert_eq!(outcome(Some(2), false, None), Outcome::Failed);
        assert_eq!(outcome(Some(2), false, s), Outcome::Incomplete);
        assert_eq!(outcome(Some(1), false, s), Outcome::ActionRequired);
        assert_eq!(outcome(Some(3), false, s), Outcome::ReviewNeeded);
        assert_eq!(outcome(Some(0), false, Some(&warns)), Outcome::ReviewNeeded);
        assert_eq!(outcome(None, true, None), Outcome::Stopped);
    }
}
