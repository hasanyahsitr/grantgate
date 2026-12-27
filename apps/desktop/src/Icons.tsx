const icons = {
  launch: "M6 4l14 8-14 8V4z",
  approvals: "M3 13l3-9h12l3 9v6H3zM3 13h5l2 3h4l2-3h5",
  sessions: "M4 4h16v16H4zM8 9l3 3-3 3m5 0h3",
  audit: "M3 11a9 9 0 1 1 2 7M3 5v6h6m3-4v5l3 2",
  setup: "M4 7h7m4 0h5M4 17h3m4 0h9M11 5h4v4h-4zM7 15h4v4H7z",
  repo: "M6 4h13v16H6a2 2 0 0 1 0-4h13M4 18V6a2 2 0 0 1 2-2m3 0v6l2-1.5 2 1.5V4",
  commit: "M2 12h5m10 0h5M7 12a5 5 0 1 0 10 0 5 5 0 1 0-10 0",
  merge:
    "M6 8v8m0-8a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5m0 13a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5m12 0a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5M6 8q1 4 6 4t6 4",
  check: "M4 12l5 5 11-11",
  close: "M6 6l12 12M6 18L18 6",
  arrow: "M5 12h14m-6-6 6 6-6 6",
  clock: "M12 3a9 9 0 1 1 0 18 9 9 0 1 1 0-18m0 4v5l3 2",
  lock: "M5 10h14v10H5zM8 10V7a4 4 0 1 1 8 0v3m-4 4v2",
};
export function Icon({
  name,
  size = 18,
}: {
  name: keyof typeof icons;
  size?: number;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.65"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={icons[name]} />
    </svg>
  );
}

export function GateTrace({ idle = false }: { idle?: boolean }) {
  return (
    <svg className="trace" viewBox="0 0 260 112" aria-hidden="true" fill="none">
      {Array.from({ length: 15 }, (_, i) => (
        <path
          key={i}
          d={`M0 ${20 + 5 * i} H56 Q72 ${20 + 5 * i} 93 ${56 + (i - 7) * 2} L135 ${56 + (i - 7) * 2} M165 ${56 + (i - 7) * 2} H184 Q204 ${56 + (i - 7) * 2} 219 ${20 + 5 * i} H260`}
          stroke="#464648"
          strokeWidth=".8"
        />
      ))}
      <path
        d="M0 55H135M165 55H260"
        stroke={idle ? "#979797" : "#ff702e"}
        strokeWidth="2"
      />
      {Array.from({ length: 5 }, (_, i) => (
        <path
          key={i}
          d={`M${130 + i * 7} ${26 - i * 3}v74`}
          stroke={idle ? "#aaa9a6" : "#ff702e"}
          strokeWidth="3"
          opacity={1 - i * 0.15}
        />
      ))}
      <circle
        cx="105"
        cy="55"
        r="5"
        fill="#171718"
        stroke={idle ? "#ccc" : "#ff702e"}
        strokeWidth="2"
      />
    </svg>
  );
}
