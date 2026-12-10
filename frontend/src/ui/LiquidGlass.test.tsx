import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { LiquidGlass } from './LiquidGlass';

describe('LiquidGlass', () => {
  it('keeps the child semantics while tracking pointer position and tilt', () => {
    render(<LiquidGlass><button type="button">Glass action</button></LiquidGlass>);
    const button = screen.getByRole('button', { name: 'Glass action' });
    button.getBoundingClientRect = () => ({
      x: 10, y: 20, left: 10, top: 20, right: 210, bottom: 120, width: 200, height: 100,
      toJSON: () => ({}),
    });

    fireEvent.pointerMove(button, { clientX: 160, clientY: 45 });

    expect(button).toHaveAttribute('data-liquid-glass', 'tilt');
    expect(button).toHaveClass('liquid-glass');
    expect(button.style.getPropertyValue('--liquid-x')).toBe('150px');
    expect(button.style.getPropertyValue('--liquid-y')).toBe('25px');
    expect(button.style.getPropertyValue('--liquid-tilt-x')).not.toBe('0deg');
  });

  it('disables tilt for fixed glass surfaces', () => {
    render(<LiquidGlass tilt={false}><section aria-label="Fixed panel" /></LiquidGlass>);
    const panel = screen.getByRole('region', { name: 'Fixed panel' });
    panel.getBoundingClientRect = () => ({
      x: 0, y: 0, left: 0, top: 0, right: 100, bottom: 100, width: 100, height: 100,
      toJSON: () => ({}),
    });

    fireEvent.pointerMove(panel, { clientX: 75, clientY: 25 });

    expect(panel).toHaveAttribute('data-liquid-glass', 'still');
    expect(panel.style.getPropertyValue('--liquid-tilt-x')).toBe('0.00deg');
  });
});
