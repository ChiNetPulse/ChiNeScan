export interface ModuleLabelAnchor {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface LabelBox extends ModuleLabelAnchor {
  moved: boolean;
  anchorX: number;
  anchorY: number;
}

export interface LabelLayoutInput {
  width: number;
  height: number;
  hub: { x: number; y: number; width: number; height: number };
  obstacles?: Array<{ x: number; y: number; width: number; height: number }>;
  labels: ModuleLabelAnchor[];
}

function intersects(a: Pick<LabelBox, 'x' | 'y' | 'width' | 'height'>, b: Pick<LabelBox, 'x' | 'y' | 'width' | 'height'>, gap = 8): boolean {
  return a.x < b.x + b.width + gap && a.x + a.width + gap > b.x && a.y < b.y + b.height + gap && a.y + a.height + gap > b.y;
}

/** Places high-priority module labels around their ring anchors without covering the hub. */
export function layoutModuleLabelBoxes({ width, height, hub, labels, obstacles = [] }: LabelLayoutInput): LabelBox[] {
  const hubBox = { x: hub.x, y: hub.y, width: hub.width, height: hub.height };
  const boxes: LabelBox[] = [];
  const centerX = width / 2;
  const centerY = height * 0.46;
  const ordered = [...labels].sort((a, b) => Math.atan2(a.y - centerY, a.x - centerX) - Math.atan2(b.y - centerY, b.x - centerX));

  for (const label of ordered) {
    const dx = label.x - centerX;
    const dy = label.y - centerY;
    const length = Math.max(1, Math.hypot(dx, dy));
    const radial = { x: dx / length, y: dy / length };
    const tangent = { x: -radial.y, y: radial.x };
    let best: LabelBox | null = null;
    let bestCost = Number.POSITIVE_INFINITY;
    for (let distance = 42; distance <= 210; distance += 14) {
      for (let tangentOffset = 0; tangentOffset <= 210; tangentOffset += 14) {
        for (const side of tangentOffset === 0 ? [0] : [-1, 1]) {
          const centerXCandidate = label.x + radial.x * distance + tangent.x * tangentOffset * side;
          const centerYCandidate = label.y + radial.y * distance + tangent.y * tangentOffset * side;
          const x = Math.max(4, Math.min(width - label.width - 4, centerXCandidate - label.width / 2));
          const y = Math.max(4, Math.min(height - label.height - 4, centerYCandidate - label.height / 2));
          const candidate: LabelBox = { ...label, x, y, moved: false, anchorX: label.x, anchorY: label.y };
          if (intersects(candidate, hubBox) || obstacles.some((obstacle) => intersects(candidate, obstacle)) || boxes.some((box) => intersects(candidate, box))) continue;
          const actualDx = x + label.width / 2 - label.x;
          const actualDy = y + label.height / 2 - label.y;
          const cost = Math.hypot(actualDx, actualDy) + tangentOffset * 0.18;
          if (cost < bestCost) {
            best = candidate;
            bestCost = cost;
          }
        }
      }
      if (best) break;
    }
    if (!best) {
      // Modules remain visible on compact desktop canvases; this last-resort sweep
      // finds the nearest free slot anywhere in the safe canvas bounds.
      for (let ring = 0; ring <= Math.max(width, height); ring += 18) {
        for (let angle = 0; angle < Math.PI * 2; angle += Math.PI / 18) {
          const x = Math.max(4, Math.min(width - label.width - 4, label.x + Math.cos(angle) * ring - label.width / 2));
          const y = Math.max(4, Math.min(height - label.height - 4, label.y + Math.sin(angle) * ring - label.height / 2));
          const candidate: LabelBox = { ...label, x, y, moved: false, anchorX: label.x, anchorY: label.y };
          if (!intersects(candidate, hubBox) && !obstacles.some((obstacle) => intersects(candidate, obstacle)) && !boxes.some((box) => intersects(candidate, box))) {
            best = candidate;
            break;
          }
        }
        if (best) break;
      }
    }
    const placed = best ?? { ...label, x: Math.max(4, Math.min(width - label.width - 4, label.x - label.width / 2)), y: Math.max(4, Math.min(height - label.height - 4, label.y - label.height / 2)) };
    boxes.push({ ...placed, moved: Math.hypot(placed.x + label.width / 2 - label.x, placed.y + label.height / 2 - label.y) > 52, anchorX: label.x, anchorY: label.y });
  }
  return boxes;
}

export function labelBoxesOverlap(a: Pick<LabelBox, 'x' | 'y' | 'width' | 'height'>, b: Pick<LabelBox, 'x' | 'y' | 'width' | 'height'>): boolean {
  return intersects(a, b, 0);
}
