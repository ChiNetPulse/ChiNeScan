import { cloneElement, useEffect, type CSSProperties, type PointerEvent, type ReactElement } from 'react';

type GlassChildProps = {
  className?: string;
  style?: CSSProperties;
  onPointerMove?: (event: PointerEvent<HTMLElement>) => void;
  onPointerLeave?: (event: PointerEvent<HTMLElement>) => void;
  'data-liquid-glass'?: string;
};

type Props = {
  children: ReactElement<GlassChildProps>;
  tilt?: boolean;
};

/** Adds reusable pointer light and shallow 3D tilt without changing a child's semantic element. */
export function LiquidGlass({ children, tilt = true }: Props) {
  useEffect(() => {
    const root = document.documentElement;
    if (root.dataset.liquidRefraction) return;
    const svgFilter = typeof SVGFEDisplacementMapElement !== 'undefined';
    const backdrop = typeof CSS !== 'undefined' && CSS.supports('backdrop-filter', 'blur(1px)');
    root.dataset.liquidRefraction = svgFilter && backdrop ? 'supported' : 'fallback';
  }, []);

  const onPointerMove = (event: PointerEvent<HTMLElement>) => {
    children.props.onPointerMove?.(event);
    const element = event.currentTarget;
    const rect = element.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    const tiltX = tilt ? ((y / rect.height) - 0.5) * -12 : 0;
    const tiltY = tilt ? ((x / rect.width) - 0.5) * 12 : 0;
    element.style.setProperty('--liquid-x', `${x}px`);
    element.style.setProperty('--liquid-y', `${y}px`);
    element.style.setProperty('--liquid-tilt-x', `${tiltX.toFixed(2)}deg`);
    element.style.setProperty('--liquid-tilt-y', `${tiltY.toFixed(2)}deg`);
  };

  const onPointerLeave = (event: PointerEvent<HTMLElement>) => {
    children.props.onPointerLeave?.(event);
    event.currentTarget.style.setProperty('--liquid-tilt-x', '0deg');
    event.currentTarget.style.setProperty('--liquid-tilt-y', '0deg');
  };

  return cloneElement(children, {
    className: [children.props.className, 'liquid-glass'].filter(Boolean).join(' '),
    'data-liquid-glass': tilt ? 'tilt' : 'still',
    onPointerMove,
    onPointerLeave,
  });
}
