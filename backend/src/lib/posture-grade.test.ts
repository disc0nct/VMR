import { describe, it, expect } from 'vitest';
import { postureGradeFor } from './posture-grade.js';

// Boundary contract: A>=90, B>=80, C>=70, D>=60, else F.
// Non-finite or negative input degrades to F (never throws, never blank).
describe('postureGradeFor', () => {
  it('grades A at 90 and 100', () => {
    expect(postureGradeFor(90)).toBe('A');
    expect(postureGradeFor(100)).toBe('A');
  });
  it('grades B/C/D at their lower bounds, F just below D', () => {
    expect(postureGradeFor(80)).toBe('B');
    expect(postureGradeFor(70)).toBe('C');
    expect(postureGradeFor(60)).toBe('D');
    expect(postureGradeFor(59)).toBe('F');
  });
  it('grades the 89/90 boundary exactly', () => {
    expect(postureGradeFor(89)).toBe('B');
    expect(postureGradeFor(90)).toBe('A');
  });
  it('grades mid-band values', () => {
    expect(postureGradeFor(85)).toBe('B');
    expect(postureGradeFor(75)).toBe('C');
    expect(postureGradeFor(63)).toBe('D');
    expect(postureGradeFor(10)).toBe('F');
  });
  it('grades 0 as F', () => {
    expect(postureGradeFor(0)).toBe('F');
  });
  it('degrades non-finite and negative input to F', () => {
    expect(postureGradeFor(NaN)).toBe('F');
    expect(postureGradeFor(Infinity)).toBe('F');
    expect(postureGradeFor(-Infinity)).toBe('F');
    expect(postureGradeFor(-1)).toBe('F');
  });
});
