import { describe, expect, it } from 'vitest';
import { labelBoxesOverlap, layoutModuleLabelBoxes } from './graph-label-layout';

describe('module label layout', () => {
  it('keeps ten module labels separated from each other and the hub', () => {
    const width = 1280;
    const height = 640;
    const labels = Array.from({ length: 10 }, (_, index) => {
      const angle = index / 10 * Math.PI * 2;
      return { id: `module-${index}`, x: width / 2 + Math.cos(angle) * 410, y: height * .46 + Math.sin(angle) * 220, width: index === 1 ? 178 : 142, height: 30 };
    });
    const hub = { x: width / 2 - 58, y: height * .46 - 50, width: 116, height: 38 };
    const placed = layoutModuleLabelBoxes({ width, height, labels, hub });
    expect(placed).toHaveLength(10);
    for (let index = 0; index < placed.length; index += 1) {
      expect(labelBoxesOverlap(placed[index]!, hub)).toBe(false);
      for (let other = index + 1; other < placed.length; other += 1) {
        expect(labelBoxesOverlap(placed[index]!, placed[other]!)).toBe(false);
      }
    }
  });
});
