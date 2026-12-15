#![forbid(unsafe_code)]
//! Cost estimation for metered `BurnCloud` workloads.

/// Estimate the purchase cost in billionths of a US dollar.
///
/// Both arrays use the order uncached input, cached input, output. Rates are
/// expressed in billionths of a dollar per million tokens. A zero cached input
/// rate inherits the uncached input rate. Round up once after summing all costs.
///
/// Returns `None` if the sum of the unrounded products exceeds `u128`.
/// A caller storing the result in a narrower ledger field must check that it fits.
///
/// ```
/// use burncloud_fleet::estimate_cost_nanos;
///
/// let rates = [1_250_000_000, 0, 5_000_000_000];
/// assert_eq!(estimate_cost_nanos([5, 0, 4], rates), Some(26_250));
/// assert_eq!(estimate_cost_nanos([3, 2, 4], rates), Some(26_250));
/// ```
#[must_use]
pub fn estimate_cost_nanos(tokens: [u64; 3], mut rates: [u64; 3]) -> Option<u128> {
    if rates[1] == 0 {
        rates[1] = rates[0];
    }
    let total = tokens
        .into_iter()
        .zip(rates)
        .try_fold(0_u128, |sum, (count, rate)| {
            sum.checked_add(u128::from(count) * u128::from(rate))
        })?;
    Some(total.div_ceil(1_000_000))
}

#[cfg(test)]
mod tests {
    use super::estimate_cost_nanos;

    #[test]
    fn cached_rate_and_rounding_apply_to_the_combined_cost() {
        let rates = [400_000, 100_000, 500_000];
        assert_eq!(estimate_cost_nanos([0; 3], rates), Some(0));
        assert_eq!(estimate_cost_nanos([1, 1, 1], rates), Some(1));
        assert_eq!(estimate_cost_nanos([1, 2, 1], rates), Some(2));
        assert_eq!(estimate_cost_nanos([0, 1, 0], [1_000_001, 0, 1]), Some(2));
    }

    #[test]
    fn wide_products_are_preserved_and_accumulation_overflow_is_rejected() {
        let rates = [u64::MAX; 3];
        assert_eq!(
            estimate_cost_nanos([1_000_001, 0, 0], rates),
            Some(u128::from(u64::MAX) + u128::from(u64::MAX).div_ceil(1_000_000))
        );
        assert_eq!(estimate_cost_nanos([u64::MAX; 3], rates), None);
    }
}
