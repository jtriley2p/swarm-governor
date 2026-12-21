import type { RefObject } from "react";

export function SplitHandle({
  container,
  width,
  onResize,
}: {
  container: RefObject<HTMLDivElement | null>;
  width: number;
  onResize: (width: number) => void;
}) {
  function resize(value: number) {
    onResize(Math.min(60, Math.max(40, Math.round(value))));
  }
  return (
    <div
      role="separator"
      aria-label="Resize event list"
      aria-orientation="vertical"
      aria-valuemin={40}
      aria-valuemax={60}
      aria-valuenow={width}
      tabIndex={0}
      className="ledger-grip"
      onPointerDown={(event) => event.currentTarget.setPointerCapture(event.pointerId)}
      onPointerMove={(event) => {
        if (!event.currentTarget.hasPointerCapture(event.pointerId)) return;
        const rect = container.current?.getBoundingClientRect();
        if (rect) resize(((event.clientX - rect.left) * 100) / rect.width);
      }}
      onKeyDown={(event) => {
        if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
        event.preventDefault();
        resize(width + (event.key === "ArrowLeft" ? -2 : 2));
      }}
    />
  );
}
