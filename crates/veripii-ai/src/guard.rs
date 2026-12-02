use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use veripii_core::{ReasonCode, VerificationDecision, VerificationRequest, Verifier, VerifyError};

#[derive(Debug, Clone)]
pub struct GuardConfig {
    pub max_calls: usize,
    pub per_call_timeout_ms: u64,
    pub total_timeout_ms: u64,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            max_calls: 500,
            per_call_timeout_ms: 2000,
            total_timeout_ms: 30_000,
        }
    }
}

#[derive(Default)]
struct GuardState {
    cache: HashMap<[u8; 32], VerificationDecision>,
    calls_made: usize,
    started_at: Option<Instant>,
}

/// Обёртка над любым Verifier с кэшированием по context_hash, бюджетом вызовов и таймаутами.
pub struct GuardedVerifier<V: Verifier> {
    inner: V,
    config: GuardConfig,
    state: Mutex<GuardState>,
}

impl<V: Verifier> GuardedVerifier<V> {
    pub fn new(inner: V, config: GuardConfig) -> Self {
        Self {
            inner,
            config,
            state: Mutex::new(GuardState::default()),
        }
    }
}

fn fallback_decision() -> VerificationDecision {
    VerificationDecision {
        p_real_pii: 0.5,
        reason_code: ReasonCode::FallbackTimeout,
    }
}

impl<V: Verifier> Verifier for GuardedVerifier<V> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }

    fn verify(&self, req: &VerificationRequest<'_>) -> Result<VerificationDecision, VerifyError> {
        {
            let mut st = self.state.lock().unwrap();
            let started = *st.started_at.get_or_insert_with(Instant::now);

            if let Some(cached) = st.cache.get(&req.context_hash) {
                return Ok(cached.clone());
            }

            let budget_exceeded =
                self.config.max_calls > 0 && st.calls_made >= self.config.max_calls;
            if budget_exceeded {
                return Err(VerifyError::BudgetExceeded);
            }
            if started.elapsed() >= Duration::from_millis(self.config.total_timeout_ms) {
                return Ok(fallback_decision());
            }
            st.calls_made += 1;
        }

        let call_start = Instant::now();
        let decision = match self.inner.verify(req) {
            Ok(dec) => {
                if call_start.elapsed() >= Duration::from_millis(self.config.per_call_timeout_ms) {
                    fallback_decision()
                } else {
                    dec
                }
            }
            Err(_) => fallback_decision(),
        };

        let mut st = self.state.lock().unwrap();
        st.cache.insert(req.context_hash, decision.clone());
        Ok(decision)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use veripii_core::{CategoryId, SensitiveText};

    use super::*;

    struct CountingVerifier(AtomicUsize);

    impl Verifier for CountingVerifier {
        fn id(&self) -> &'static str {
            "counting"
        }

        fn verify(
            &self,
            _req: &VerificationRequest<'_>,
        ) -> Result<VerificationDecision, VerifyError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(VerificationDecision {
                p_real_pii: 0.9,
                reason_code: ReasonCode::RealData,
            })
        }
    }

    #[test]
    fn cache_deduplicates_identical_hashes_and_budget_caps_unique_calls() {
        let counter = CountingVerifier(AtomicUsize::new(0));
        let guarded = GuardedVerifier::new(
            counter,
            GuardConfig {
                max_calls: 2,
                per_call_timeout_ms: 2000,
                total_timeout_ms: 30_000,
            },
        );
        let secret = SensitiveText::new("ctx");

        let make_req = |h: u8| VerificationRequest {
            rule_id: "contact.email",
            category: &CategoryId::CONTACT,
            file_path: "a.txt",
            context_window: &secret,
            context_hash: [h; 32],
        };

        // 3 одинаковых запроса -> 1 вызов inner
        for _ in 0..3 {
            let d = guarded.verify(&make_req(1)).unwrap();
            assert_eq!(d.reason_code, ReasonCode::RealData);
        }
        assert_eq!(guarded.inner.0.load(Ordering::SeqCst), 1);

        // 2-й уникальный запрос -> в бюджете
        let d2 = guarded.verify(&make_req(2)).unwrap();
        assert_eq!(d2.reason_code, ReasonCode::RealData);
        assert_eq!(guarded.inner.0.load(Ordering::SeqCst), 2);

        // 3-й и 4-й уникальные запросы -> превышение бюджета -> Err(VerifyError::BudgetExceeded)
        assert!(matches!(
            guarded.verify(&make_req(3)),
            Err(VerifyError::BudgetExceeded)
        ));
        assert_eq!(guarded.inner.0.load(Ordering::SeqCst), 2);
    }
}
