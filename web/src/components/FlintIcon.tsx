import type { SVGProps } from "react";

export type FlintIconRole =
  | "clock"
  | "close"
  | "error"
  | "info"
  | "left"
  | "right"
  | "search"
  | "send"
  | "warning";

interface FlintIconProps extends Omit<SVGProps<SVGSVGElement>, "children"> {
  role: FlintIconRole;
  /** 16px beside text (default), 20px alone. */
  size?: 16 | 20;
}

export function FlintIcon({ role, size = 16, className = "", ...props }: FlintIconProps) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 16 16"
      width={size}
      height={size}
      aria-hidden="true"
      className={`shrink-0 ${className}`.trim()}
      {...props}
    >
      <g
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="square"
        strokeLinejoin="miter"
      >
        {role === "clock" && (
          <>
            <rect x="2" y="2" width="12" height="12" />
            <polyline points="8,4.5 8,8 10.75,9.75" />
          </>
        )}
        {role === "close" && (
          <>
            <line x1="3.5" y1="3.5" x2="12.5" y2="12.5" />
            <line x1="12.5" y1="3.5" x2="3.5" y2="12.5" />
          </>
        )}
        {role === "error" && (
          <>
            <polygon points="5.25,2 10.75,2 14,5.25 14,10.75 10.75,14 5.25,14 2,10.75 2,5.25" />
            <line x1="6" y1="6" x2="10" y2="10" />
            <line x1="10" y1="6" x2="6" y2="10" />
          </>
        )}
        {role === "info" && (
          <>
            <rect x="2" y="2" width="12" height="12" />
            <line x1="8" y1="7.5" x2="8" y2="11" />
            <line x1="8" y1="4.75" x2="8" y2="5" />
          </>
        )}
        {role === "left" && <polyline points="10,3 5,8 10,13" />}
        {role === "right" && <polyline points="6,3 11,8 6,13" />}
        {role === "search" && (
          <>
            <polygon points="4.5,2 8.5,2 11,4.5 11,8.5 8.5,11 4.5,11 2,8.5 2,4.5" />
            <line x1="10" y1="10" x2="14" y2="14" />
          </>
        )}
        {role === "send" && (
          <>
            <polygon points="2,2.5 14,8 2,13.5 4.5,8" />
            <line x1="4.5" y1="8" x2="9" y2="8" />
          </>
        )}
        {role === "warning" && (
          <>
            <polygon points="8,2 14.5,13.5 1.5,13.5" />
            <line x1="8" y1="6.25" x2="8" y2="9.25" />
            <line x1="8" y1="11.25" x2="8" y2="11.5" />
          </>
        )}
      </g>
    </svg>
  );
}

export function FlintLoader({ label }: { label?: string }) {
  return (
    <span className="inline-flex items-center gap-2 text-[var(--color-text-muted)]">
      <span className="flint-loader" aria-hidden="true">
        <span />
        <span />
        <span />
      </span>
      {label && <span className="flint-small">{label}</span>}
    </span>
  );
}
