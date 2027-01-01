// SPDX-License-Identifier: MIT

//! FSRS-5 memory model with whole-day scheduling.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::clamp;
use crate::go::{self, string_enum};

/// FSRS review rating (1 = Again .. 4 = Easy). Out-of-range values are
/// clamped by every function that consumes a rating.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Rating(pub i64);

impl Rating {
    /// Failed recall.
    pub const AGAIN: Rating = Rating(1);
    /// Effortful recall.
    pub const HARD: Rating = Rating(2);
    /// Normal recall.
    pub const GOOD: Rating = Rating(3);
    /// Easy recall.
    pub const EASY: Rating = Rating(4);
}

string_enum! {
    /// FSRS card state.
    CardState {
        /// Never reviewed.
        New => "new",
        /// First exposure failed.
        Learning => "learning",
        /// In spaced review.
        Review => "review",
        /// Lapsed.
        Relearning => "relearning",
    }
}

/// Identifies the memory equations and default parameters (FSRS-5).
pub const FSRS_VERSION: &str = "FSRS-5";
/// Target retention of the scheduler.
pub const FSRS_DESIRED_RETENTION: f64 = 0.9;

const FSRS_DECAY: f64 = -0.5;
const FSRS_FACTOR: f64 = 19.0 / 81.0;
/// Interval ceiling in days (100 years).
pub const FSRS_MAXIMUM_INTERVAL: i64 = 36500;
const FSRS_EPSILON: f64 = 1e-9;

const W: [f64; 19] = [
    0.40255, 1.18385, 3.173, 15.69105, 7.1949, 0.5345, 1.4604, 0.0046, 1.54575, 0.1192, 1.01925,
    1.9395, 0.11, 0.29605, 2.2698, 0.2315, 2.9898, 0.51655, 0.6621,
];

/// An FSRS memory card.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FsrsCard {
    /// Stability (days).
    #[serde(with = "go::f64_nonfinite")]
    pub stability: f64,
    /// Difficulty (1..10).
    #[serde(with = "go::f64_nonfinite")]
    pub difficulty: f64,
    /// Interval preceding the last review.
    pub elapsed_days: i64,
    /// Scheduled interval.
    pub scheduled_days: i64,
    /// Reviews.
    pub reps: i64,
    /// Lapses.
    pub lapses: i64,
    /// State.
    pub state: CardState,
    /// Last review (Go zero time when never reviewed).
    #[serde(default = "go::default_time")]
    pub last_review: DateTime<Utc>,
}

impl Default for FsrsCard {
    fn default() -> Self {
        Self {
            stability: 0.0,
            difficulty: 0.0,
            elapsed_days: 0,
            scheduled_days: 0,
            reps: 0,
            lapses: 0,
            state: CardState::default(),
            last_review: go::zero_time(),
        }
    }
}

/// Retrievability after `elapsed_days` at `stability`; 0 for invalid
/// stability. Negative ages count as 0.
pub fn retrievability(elapsed_days: i64, stability: f64) -> f64 {
    if stability <= 0.0 || stability.is_nan() || stability.is_infinite() {
        return 0.0;
    }
    let elapsed = elapsed_days.max(0);
    (1.0 + FSRS_FACTOR * elapsed as f64 / stability).powf(FSRS_DECAY)
}

/// Fractional days for retrievability to decay from `current` to `target`.
pub fn days_until_retrievability(stability: f64, current: f64, target: f64) -> f64 {
    #[allow(clippy::neg_cmp_op_on_partial_ord)]
    if stability <= 0.0
        || stability.is_nan()
        || stability.is_infinite()
        || !(current > 0.0)
        || current > 1.0
        || !(target > 0.0)
        || target >= current
    {
        return 0.0;
    }
    let age = |r: f64| stability / FSRS_FACTOR * (r.powf(1.0 / FSRS_DECAY) - 1.0);
    (age(target) - age(current)).max(0.0)
}

/// Whole days elapsed since `last_review` (0 when absent, zero or future).
pub fn current_elapsed_days(now: DateTime<Utc>, last_review: Option<&DateTime<Utc>>) -> i64 {
    let Some(last) = last_review else {
        return 0;
    };
    if go::is_zero(last) || !(now > *last) {
        return 0;
    }
    let elapsed = go::f64_to_int(go::duration_hours(go::sub_nanos(&now, last)) / 24.0);
    elapsed.max(0)
}

/// Retrievability from the card's current age.
pub fn current_retrievability(
    now: DateTime<Utc>,
    last_review: Option<&DateTime<Utc>>,
    stability: f64,
) -> f64 {
    retrievability(current_elapsed_days(now, last_review), stability)
}

fn clamp_rating(rating: Rating) -> Rating {
    Rating(rating.0.clamp(1, 4))
}

/// Initial stability of a first review.
pub fn initial_stability(rating: Rating) -> f64 {
    W[(clamp_rating(rating).0 - 1) as usize]
}

/// Initial difficulty of a first review.
pub fn initial_difficulty(rating: Rating) -> f64 {
    let r = clamp_rating(rating);
    let d = W[4] - (W[5] * (r.0 - 1) as f64).exp() + 1.0;
    clamp(d, 1.0, 10.0)
}

fn next_difficulty(d: f64, rating: Rating) -> f64 {
    let rating = clamp_rating(rating);
    let d = fsrs_difficulty(d);
    let delta = -W[6] * (rating.0 - 3) as f64;
    let damped = d + delta * (10.0 - d) / 9.0;
    let new_d = W[7] * initial_difficulty(Rating::EASY) + (1.0 - W[7]) * damped;
    clamp(new_d, 1.0, 10.0)
}

fn next_recall_stability(d: f64, s: f64, r: f64, rating: Rating) -> f64 {
    let d = fsrs_difficulty(d);
    let s = positive_stability(s, FSRS_EPSILON);
    let r = fsrs_retrievability(r);
    let modifier = match clamp_rating(rating) {
        Rating::HARD => W[15],
        Rating::EASY => W[16],
        _ => 1.0,
    };
    let next = s
        * (W[8].exp() * (11.0 - d) * s.powf(-W[9]) * ((W[10] * (1.0 - r)).exp() - 1.0) * modifier
            + 1.0);
    positive_stability(next, s)
}

fn next_forget_stability(d: f64, s: f64, r: f64) -> f64 {
    let d = fsrs_difficulty(d);
    let s = positive_stability(s, FSRS_EPSILON);
    let r = fsrs_retrievability(r);
    let next = W[11] * d.powf(-W[12]) * ((s + 1.0).powf(W[13]) - 1.0) * (W[14] * (1.0 - r)).exp();
    positive_stability(next, FSRS_EPSILON)
}

fn next_short_term_stability(s: f64, rating: Rating) -> f64 {
    let s = positive_stability(s, FSRS_EPSILON);
    let rating = clamp_rating(rating);
    let next = s * (W[17] * ((rating.0 - 3) as f64 + W[18])).exp();
    positive_stability(next, s)
}

fn fsrs_difficulty(d: f64) -> f64 {
    if d.is_nan() || d.is_infinite() {
        return initial_difficulty(Rating::GOOD);
    }
    clamp(d, 1.0, 10.0)
}

fn positive_stability(s: f64, fallback: f64) -> f64 {
    if s <= 0.0 || s.is_nan() || s.is_infinite() {
        return fallback;
    }
    s
}

fn fsrs_retrievability(r: f64) -> f64 {
    if r.is_nan() || r.is_infinite() {
        return 0.0;
    }
    clamp(r, 0.0, 1.0)
}

/// Whole-day interval reaching `desired_retention` (default target when
/// invalid), between 1 and [`FSRS_MAXIMUM_INTERVAL`].
pub fn next_interval(stability: f64, desired_retention: f64) -> i64 {
    let stability = positive_stability(stability, FSRS_EPSILON);
    let mut retention = desired_retention;
    if retention <= 0.0 || retention > 1.0 || retention.is_nan() || retention.is_infinite() {
        retention = FSRS_DESIRED_RETENTION;
    }
    let interval = stability * ((retention.powf(1.0 / FSRS_DECAY) - 1.0) / FSRS_FACTOR);
    if interval >= FSRS_MAXIMUM_INTERVAL as f64 {
        return FSRS_MAXIMUM_INTERVAL;
    }
    go::f64_to_int(1f64.max(interval.round()))
}

/// Advances the card on an observed response at `now`.
pub fn review_card(card: &FsrsCard, rating: Rating, now: DateTime<Utc>) -> FsrsCard {
    let rating = clamp_rating(rating);
    let last_review = if go::is_zero(&card.last_review) {
        None
    } else {
        Some(&card.last_review)
    };
    let elapsed_days = current_elapsed_days(now, last_review);
    let r = retrievability(elapsed_days, card.stability);
    let mut new_card = card.clone();
    new_card.elapsed_days = elapsed_days;
    new_card.last_review = now;
    new_card.reps += 1;

    match card.state {
        CardState::New => {
            new_card.stability = initial_stability(rating);
            new_card.difficulty = initial_difficulty(rating);
            if rating == Rating::AGAIN {
                new_card.state = CardState::Learning;
                new_card.scheduled_days = 0;
            } else {
                new_card.state = CardState::Review;
                new_card.scheduled_days = next_interval(new_card.stability, FSRS_DESIRED_RETENTION);
            }
        }
        CardState::Learning | CardState::Relearning | CardState::Review => {
            new_card.difficulty = next_difficulty(card.difficulty, rating);
            new_card.stability =
                if card.stability <= 0.0 || card.stability.is_nan() || card.stability.is_infinite()
                {
                    initial_stability(rating)
                } else if elapsed_days == 0 && last_review.is_some() {
                    next_short_term_stability(card.stability, rating)
                } else if rating == Rating::AGAIN {
                    let max_after_lapse = card.stability / (W[17] * W[18]).exp();
                    max_after_lapse.min(next_forget_stability(card.difficulty, card.stability, r))
                } else {
                    next_recall_stability(card.difficulty, card.stability, r, rating)
                };
            if rating == Rating::AGAIN {
                if card.state == CardState::Review {
                    new_card.lapses += 1;
                    new_card.state = CardState::Relearning;
                }
                new_card.scheduled_days = 0;
            } else {
                new_card.state = CardState::Review;
                new_card.scheduled_days = next_interval(new_card.stability, FSRS_DESIRED_RETENTION);
            }
        }
        CardState::Other(_) => {}
    }
    new_card
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 9, 6, 12, 0, 0).unwrap()
    }

    fn hours(h: i64) -> chrono::TimeDelta {
        chrono::TimeDelta::hours(h)
    }

    fn approx(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }

    fn card(state: CardState, d: f64, s: f64, last: DateTime<Utc>) -> FsrsCard {
        FsrsCard {
            state,
            difficulty: d,
            stability: s,
            last_review: last,
            ..FsrsCard::default()
        }
    }

    #[test]
    fn initial_state_reference() {
        for (rating, d, s, days) in [
            (Rating::AGAIN, 7.1949, 0.40255, 0),
            (Rating::HARD, 6.488305268471453, 1.18385, 1),
            (Rating::GOOD, 5.282434422319005, 3.173, 3),
            (Rating::EASY, 3.224501589371368, 15.69105, 16),
        ] {
            let got = review_card(
                &FsrsCard {
                    state: CardState::New,
                    ..FsrsCard::default()
                },
                rating,
                now(),
            );
            assert!(
                approx(got.difficulty, d, 1e-12)
                    && approx(got.stability, s, 1e-12)
                    && got.scheduled_days == days,
                "{rating:?} {got:?}"
            );
        }
    }

    #[test]
    fn delayed_review_reference() {
        let c = FsrsCard {
            reps: 17,
            lapses: 2,
            ..card(CardState::Review, 5.0, 2.0, now() - hours(48))
        };
        for (rating, d, s, days) in [
            (Rating::AGAIN, 6.607035107311108, 0.783659085779702, 0),
            (Rating::HARD, 5.799433907311109, 3.287542542076151, 3),
            (Rating::GOOD, 4.991832707311108, 7.56173884266156, 8),
            (Rating::EASY, 4.184231507311108, 18.62848679178953, 19),
        ] {
            let got = review_card(&c, rating, now());
            assert!(
                approx(got.difficulty, d, 1e-12)
                    && approx(got.stability, s, 1e-12)
                    && got.scheduled_days == days,
                "{rating:?} {got:?}"
            );
            let (want_state, want_lapses) = if rating == Rating::AGAIN {
                (CardState::Relearning, 3)
            } else {
                (CardState::Review, 2)
            };
            assert_eq!(
                (
                    got.reps,
                    got.lapses,
                    got.state.clone(),
                    got.elapsed_days,
                    got.last_review
                ),
                (18, want_lapses, want_state, 2, now())
            );
        }
    }

    #[test]
    fn same_day_memory_update_across_states() {
        let cases = [
            (Rating::AGAIN, 1.002057048387017),
            (Rating::HARD, 1.679682748761864),
            (Rating::GOOD, 2.815542429475082),
            (Rating::EASY, 4.719509787201092),
        ];
        for state in [
            CardState::Learning,
            CardState::Relearning,
            CardState::Review,
        ] {
            for age in [chrono::TimeDelta::minutes(1), hours(23)] {
                for (rating, s) in cases {
                    let got =
                        review_card(&card(state.clone(), 5.0, 2.0, now() - age), rating, now());
                    assert!(got.elapsed_days == 0 && approx(got.stability, s, 1e-12));
                }
            }
        }
        let got = review_card(
            &card(CardState::Learning, 5.0, 2.0, now() - hours(24)),
            Rating::GOOD,
            now(),
        );
        assert!(got.elapsed_days == 1 && got.stability > 2.815542429475082);
    }

    #[test]
    fn rating_monotonicity() {
        for d in [1.0, 5.0, 9.9, 10.0] {
            for s in [0.1, 2.0, 100.0] {
                for age in [hours(1), hours(24), hours(30 * 24)] {
                    let c = card(CardState::Review, d, s, now() - age);
                    let mut previous = review_card(&c, Rating::AGAIN, now());
                    for rating in [Rating::HARD, Rating::GOOD, Rating::EASY] {
                        let current = review_card(&c, rating, now());
                        assert!(
                            current.difficulty <= previous.difficulty
                                && current.stability >= previous.stability
                                && current.scheduled_days >= previous.scheduled_days
                        );
                        previous = current;
                    }
                }
            }
        }
    }

    #[test]
    fn lapse_then_relearning_cannot_create_stability() {
        let c = card(CardState::Review, 1.0, 0.1, now() - hours(365 * 24));
        let lapsed = review_card(&c, Rating::AGAIN, now());
        let relearned = review_card(&lapsed, Rating::GOOD, now() + chrono::TimeDelta::minutes(1));
        assert!(lapsed.stability < c.stability && relearned.stability <= c.stability + 1e-12);
    }

    #[test]
    fn malformed_state_and_ratings_remain_finite() {
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, 0.0] {
            for state in [
                CardState::New,
                CardState::Learning,
                CardState::Relearning,
                CardState::Review,
            ] {
                for rating in [-100, 1, 2, 3, 4, 100] {
                    let got = review_card(
                        &card(state.clone(), value, value, now() - hours(48)),
                        Rating(rating),
                        now(),
                    );
                    assert!(got.difficulty.is_finite() && (1.0..=10.0).contains(&got.difficulty));
                    assert!(got.stability.is_finite() && got.stability > 0.0);
                    assert!((0..=FSRS_MAXIMUM_INTERVAL).contains(&got.scheduled_days));
                }
            }
            assert_eq!(retrievability(1, value), 0.0);
        }
        for state in [
            CardState::New,
            CardState::Learning,
            CardState::Relearning,
            CardState::Review,
        ] {
            let c = card(state, 5.0, 2.0, now() - hours(1));
            assert_eq!(
                review_card(&c, Rating(-1), now()),
                review_card(&c, Rating::AGAIN, now())
            );
            assert_eq!(
                review_card(&c, Rating(100), now()),
                review_card(&c, Rating::EASY, now())
            );
        }
    }

    #[test]
    fn interval_bounds() {
        for retention in [0.0, -1.0, 2.0, f64::NAN, f64::INFINITY] {
            assert_eq!(next_interval(10.0, retention), 10);
        }
        assert_eq!(
            next_interval(f64::MAX, FSRS_DESIRED_RETENTION),
            FSRS_MAXIMUM_INTERVAL
        );
        assert_eq!(next_interval(f64::MAX, 1.0), 1);
    }
}
