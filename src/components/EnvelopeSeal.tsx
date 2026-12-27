type EnvelopeSealProps = {
  className?: string;
};

// Wavy wax-seal outline: a circle whose radius ripples slightly.
// Computed once, deterministic (same shape on every render).
const SEAL_POINTS = (() => {
  const points: string[] = [];
  const n = 90;
  for (let i = 0; i < n; i++) {
    const t = (2 * Math.PI * i) / n;
    const r = 86 + 5 * Math.sin(5 * t) + 3 * Math.sin(9 * t + 1);
    points.push(
      `${(r * Math.cos(t)).toFixed(1)},${(r * Math.sin(t)).toFixed(1)}`,
    );
  }
  return points.join(" ");
})();

/**
 * Full-width envelope illustration for the bottom of the login panel:
 * light top flap, darker body, and a purple wax seal with a keyhole.
 */
export default function EnvelopeSeal({ className }: EnvelopeSealProps) {
  return (
    <svg
      viewBox="0 0 600 400"
      preserveAspectRatio="xMidYMid slice"
      className={className}
      role="img"
      aria-label="Envelope closed with a wax seal"
    >
      {/* envelope body */}
      <rect width="600" height="400" fill="#2B2B30" />
      {/* bottom fold */}
      <polygon points="0,400 300,220 600,400" fill="#26262A" />
      {/* top flap */}
      <polygon points="0,0 600,0 300,220" fill="#3A3A40" />
      {/* flap edges */}
      <path
        d="M0 0 L300 220 L600 0"
        fill="none"
        stroke="#5C5C63"
        strokeWidth="3"
      />
      <path
        d="M0 400 L300 220 L600 400"
        fill="none"
        stroke="#1F1F23"
        strokeWidth="2"
      />

      {/* wax seal */}
      <g transform="translate(300 222)">
        <polygon
          points={SEAL_POINTS}
          fill="#6E0096"
          transform="translate(0 10)"
        />
        <polygon points={SEAL_POINTS} fill="#C000FF" />
        <circle r="50" fill="#9600C8" />
        {/* keyhole */}
        <circle cx="0" cy="-12" r="15" fill="#FFFFFF" />
        <path d="M-9 -2 L9 -2 L13 36 L-13 36 Z" fill="#FFFFFF" />
      </g>
    </svg>
  );
}
