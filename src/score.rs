//! Puntaje de salud: 100 menos el peso de cada hallazgo, por categoría.

use crate::model::{Category, CategoryScore, Finding, Score};

pub fn compute(findings: &[Finding]) -> Score {
    let mut penalty = [0u32; 5];
    let mut total_penalty = 0u32;

    for finding in findings {
        let weight = finding.severity.weight();
        total_penalty += weight;
        penalty[category_index(finding.category)] += weight;
    }

    let by_category = Category::ALL
        .iter()
        .map(|&category| CategoryScore {
            category,
            score: 100u32.saturating_sub(penalty[category_index(category)]),
        })
        .collect();

    Score {
        total: 100u32.saturating_sub(total_penalty),
        by_category,
    }
}

fn category_index(category: Category) -> usize {
    match category {
        Category::System => 0,
        Category::Processes => 1,
        Category::Startup => 2,
        Category::Software => 3,
        Category::Security => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    fn finding(severity: Severity, category: Category) -> Finding {
        Finding::new("x", category, severity, "t", "d")
    }

    #[test]
    fn clean_machine_scores_100() {
        let score = compute(&[]);
        assert_eq!(score.total, 100);
        assert_eq!(score.grade(), "Excelente");
        assert!(score.by_category.iter().all(|c| c.score == 100));
    }

    #[test]
    fn critical_finding_subtracts_25() {
        let score = compute(&[finding(Severity::Critical, Category::Security)]);
        assert_eq!(score.total, 75);
        assert_eq!(score.of(Category::Security), 75);
        assert_eq!(score.of(Category::System), 100);
    }

    #[test]
    fn score_never_goes_below_zero() {
        let findings: Vec<_> = (0..10)
            .map(|_| finding(Severity::Critical, Category::Processes))
            .collect();
        let score = compute(&findings);
        assert_eq!(score.total, 0);
        assert_eq!(score.of(Category::Processes), 0);
    }

    #[test]
    fn adding_findings_never_increases_score() {
        let one = compute(&[finding(Severity::Medium, Category::Startup)]);
        let two = compute(&[
            finding(Severity::Medium, Category::Startup),
            finding(Severity::Low, Category::System),
        ]);
        assert!(two.total <= one.total);
    }

    #[test]
    fn grades_follow_thresholds() {
        let cases = [
            (100, "Excelente"),
            (80, "Buena"),
            (60, "Mejorable"),
            (40, "Mala"),
            (10, "Crítica"),
        ];
        for (value, expected) in cases {
            let score = Score {
                total: value,
                by_category: vec![],
            };
            assert_eq!(score.grade(), expected, "puntaje {value}");
        }
    }
}
