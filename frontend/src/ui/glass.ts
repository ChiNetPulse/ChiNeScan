import { useEffect } from 'react';

/** Adds pointer-position CSS variables to semantic controls/cards marked data-glass. */
export function useGlassTracking(enabled = true) {
  useEffect(() => {
    if (!enabled) return;
    let frame = 0;
    let lastSurface: HTMLElement | null = null;
    let lastX = -1;
    let lastY = -1;
    let pointer = { x: 0, y: 0, target: null as EventTarget | null };
    const move = (event: PointerEvent) => {
      pointer = { x: event.clientX, y: event.clientY, target: event.target };
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        if (!(pointer.target instanceof Element)) return;
        const surface = pointer.target.closest<HTMLElement>('[data-glass], .status-badge, .status, .severity-pill, .text-button, .secondary-button, .primary-button, .panel, .welcome-strip');
        if (!surface || surface.matches('.graph-stage') || (surface === lastSurface && Math.abs(pointer.x - lastX) < 3 && Math.abs(pointer.y - lastY) < 3)) return;
        const rect = surface.getBoundingClientRect();
        surface.style.setProperty('--glass-x', `${pointer.x - rect.left}px`);
        surface.style.setProperty('--glass-y', `${pointer.y - rect.top}px`);
        lastSurface = surface;
        lastX = pointer.x;
        lastY = pointer.y;
      });
    };
    const keyboardActivate = (event: KeyboardEvent) => {
      if (event.key !== ' ') return;
      const target = event.target;
      if (!(target instanceof Element)) return;
      const row = target.closest<HTMLElement>('tr[role="button"]');
      if (row) { event.preventDefault(); row.click(); }
    };
    document.addEventListener('pointermove', move, { passive: true });
    document.addEventListener('keydown', keyboardActivate);
    return () => { cancelAnimationFrame(frame); document.removeEventListener('pointermove', move); document.removeEventListener('keydown', keyboardActivate); };
  }, [enabled]);
}
