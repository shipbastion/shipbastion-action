export const GRADE_SCALE = ['F', 'D-', 'D', 'D+', 'C-', 'C', 'C+', 'B-', 'B', 'B+', 'A-', 'A', 'A+'];

const GRADE_RANK = new Map(GRADE_SCALE.map((grade, index) => [grade, index + 1]));

/**
 * Normalize a letter grade string (e.g. "b+" -> "B+").
 * Returns null if not recognized.
 *
 * @param {string | null | undefined} value
 * @returns {string | null}
 */
export function normalizeGrade(value) {
  const cleaned = String(value ?? '').trim().toUpperCase();
  if (!cleaned) return null;
  return GRADE_RANK.has(cleaned) ? cleaned : null;
}

/**
 * Derive a letter grade from a numeric 0-100 score when the API omits one.
 *
 * @param {number} score
 * @returns {string}
 */
export function scoreToGrade(score) {
  const n = Number(score);
  if (!Number.isFinite(n)) return 'F';
  if (n >= 95) return 'A+';
  if (n >= 90) return 'A';
  if (n >= 85) return 'A-';
  if (n >= 80) return 'B+';
  if (n >= 75) return 'B';
  if (n >= 70) return 'B-';
  if (n >= 65) return 'C+';
  if (n >= 60) return 'C';
  if (n >= 55) return 'C-';
  if (n >= 50) return 'D+';
  if (n >= 45) return 'D';
  if (n >= 40) return 'D-';
  return 'F';
}

/**
 * Compare two letter grades.
 * Returns positive if gradeA > gradeB, 0 if equal, negative if gradeA < gradeB.
 *
 * @param {string} gradeA
 * @param {string} gradeB
 * @returns {number}
 */
export function compareGrades(gradeA, gradeB) {
  const normA = normalizeGrade(gradeA);
  const normB = normalizeGrade(gradeB);
  if (!normA) throw new Error(`Unknown grade: "${gradeA}"`);
  if (!normB) throw new Error(`Unknown grade: "${gradeB}"`);
  return GRADE_RANK.get(normA) - GRADE_RANK.get(normB);
}

/**
 * Evaluate whether actualGrade meets or exceeds optional failBelowGrade.
 *
 * @param {string} actualGrade
 * @param {string} failBelowGrade
 * @returns {{ passed: boolean, threshold: string | null, reason: string | null }}
 */
export function evaluateGradeGate(actualGrade, failBelowGrade) {
  const rawThreshold = String(failBelowGrade ?? '').trim();
  if (!rawThreshold) {
    return { passed: true, threshold: null, reason: null };
  }

  const threshold = normalizeGrade(rawThreshold);
  if (!threshold) {
    throw new Error(
      `Invalid "fail-below-grade" value "${rawThreshold}". Accepted grades: ${[...GRADE_SCALE].reverse().join(', ')}`
    );
  }

  const normalizedActual = normalizeGrade(actualGrade) ?? 'F';
  const passed = compareGrades(normalizedActual, threshold) >= 0;

  return {
    passed,
    threshold,
    reason: passed
      ? null
      : `Audit grade ${normalizedActual} is below required minimum grade ${threshold}.`,
  };
}
