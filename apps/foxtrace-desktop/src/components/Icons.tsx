import React from "react";

interface IconProps {
  size?: number;
  className?: string;
}

const baseProps = (size: number, className?: string): React.SVGProps<SVGSVGElement> => ({
  width: size,
  height: size,
  viewBox: "0 0 16 16",
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 1.6,
  strokeLinecap: "square",
  strokeLinejoin: "miter",
  "aria-hidden": true,
  className,
});

export function FoxTraceMark({ size = 16, className }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <rect x="0.75" y="0.75" width="14.5" height="14.5" rx="1.5" stroke="currentColor" strokeWidth="1.2" opacity="0.4" />
      <path d="M3 3.5L6.2 6.2H9.8L13 3.5L12 9.5L8 12.2L4 9.5L3 3.5Z" fill="var(--accent)" />
      <path d="M2.5 13.6H13.5" stroke="var(--cyan)" strokeWidth="1.4" />
    </svg>
  );
}

export function IconPlus({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <path d="M8 3V13M3 8H13" />
    </svg>
  );
}

export function IconStop({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <rect x="3.5" y="3.5" width="9" height="9" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function IconRefresh({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <path d="M13 8A5 5 0 1 1 11.4 4.3" />
      <path d="M12.5 2.5V5.2H9.8" />
    </svg>
  );
}

export function IconFolder({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <path d="M2 3.5H6.2L7.7 5.2H14V12.5H2V3.5Z" />
    </svg>
  );
}

export function IconSun({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <circle cx="8" cy="8" r="2.8" />
      <path d="M8 1.5V3M8 13V14.5M1.5 8H3M13 8H14.5M3.4 3.4L4.5 4.5M11.5 11.5L12.6 12.6M12.6 3.4L11.5 4.5M4.5 11.5L3.4 12.6" />
    </svg>
  );
}

export function IconMoon({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <path d="M12.8 10.2A5.2 5.2 0 0 1 5.8 3.2A5.4 5.4 0 1 0 12.8 10.2Z" />
    </svg>
  );
}

export function IconTraffic({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <path d="M2.5 5.5H13.5M10.5 2.8L13.5 5.5L10.5 8.2" />
      <path d="M13.5 10.5H2.5M5.5 7.8L2.5 10.5L5.5 13.2" />
    </svg>
  );
}

export function IconFingerprint({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <path d="M3.2 8.5A4.8 4.8 0 0 1 12.8 8.5" />
      <path d="M5.4 12.5V8.4A2.6 2.6 0 0 1 10.6 8.4V11.2" />
      <path d="M8 7.8V13.5" />
      <path d="M2 5.2A7 7 0 0 1 14 5.2" />
    </svg>
  );
}

export function IconCode({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <path d="M5.5 4.2L2 8L5.5 11.8" />
      <path d="M10.5 4.2L14 8L10.5 11.8" />
      <path d="M9.2 3L6.8 13" />
    </svg>
  );
}

export function IconFlow({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <rect x="2" y="2.2" width="4" height="3.6" />
      <rect x="10" y="2.2" width="4" height="3.6" />
      <rect x="6" y="10.2" width="4" height="3.6" />
      <path d="M4 5.8V8H12V5.8M8 8V10.2" />
    </svg>
  );
}

export function IconCpu({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <rect x="4.5" y="4.5" width="7" height="7" />
      <path d="M6.5 2V4.5M9.5 2V4.5M6.5 11.5V14M9.5 11.5V14M2 6.5H4.5M2 9.5H4.5M11.5 6.5H14M11.5 9.5H14" />
    </svg>
  );
}

export function IconServer({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <rect x="2.5" y="2.5" width="11" height="4.5" />
      <rect x="2.5" y="9" width="11" height="4.5" />
      <path d="M5 4.8H5.1M5 11.2H5.1" />
    </svg>
  );
}

export function IconEvidence({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <path d="M2.5 3.5H13.5M2.5 6.8H13.5M2.5 10.1H10.5M2.5 13.2H8.5" />
    </svg>
  );
}

export function IconNotebook({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <rect x="3" y="2" width="10" height="12" />
      <path d="M5.5 5.2H10.5M5.5 8H10.5M5.5 10.8H8.8" />
    </svg>
  );
}

export function IconWrench({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <path d="M10.6 2.4A3.2 3.2 0 0 0 7.2 6.8L2.8 11.2L4.8 13.2L9.2 8.8A3.2 3.2 0 0 0 13.6 5.4L11.4 7.6L8.4 4.6L10.6 2.4Z" />
    </svg>
  );
}

export function IconTerminal({ size = 14, className }: IconProps) {
  return (
    <svg {...baseProps(size, className)}>
      <rect x="2" y="2.5" width="12" height="11" />
      <path d="M4.8 6L7.2 8L4.8 10M8.5 10H11.2" />
    </svg>
  );
}
