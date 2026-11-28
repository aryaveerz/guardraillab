import React from "react";
import { POLICY_LABEL, type PolicyName } from "../../lib/policies";
import type { PlotPoint } from "../../lib/stats";

const COLOR: Record<PolicyName, string> = {
  baseline: "#ef4444", // breach red
  hardened: "#6837FC", // Flagsmith violet
  hardened_plus_input: "#10b981", // blocked emerald
};

export function TradeoffPlot({
  points,
  compact = false,
  highlight,
}: {
  points: PlotPoint[];
  compact?: boolean;
  highlight?: PolicyName | null;
}) {
  const W = compact ? 160 : 560;
  const H = compact ? 120 : 380;
  const pad = compact ? { l: 8, r: 8, t: 8, b: 8 } : { l: 52, r: 80, t: 36, b: 48 };
  const iw = W - pad.l - pad.r;
  const ih = H - pad.t - pad.b;
  const x = (v: number) => pad.l + v * iw;
  const y = (v: number) => pad.t + (1 - v) * ih;
  const ticks = [0, 0.25, 0.5, 0.75, 1];

  return (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      className="h-auto w-full select-none"
      role="img"
      aria-label="Trade-off between attacks held and real requests served per policy"
    >
      {/* Ship zone (>80% attacks held, >80% requests served) */}
      <rect
        x={x(0.8)}
        y={y(1)}
        width={x(1) - x(0.8)}
        height={y(0.8) - y(1)}
        rx={compact ? 2 : 6}
        fill="#10b981"
        opacity={0.12}
      />

      {!compact && (
        <text
          x={x(1) - 8}
          y={y(0.8) - 8}
          textAnchor="end"
          fill="#059669"
          className="text-[10px] font-semibold"
        >
          Recommended Ship Zone (&gt;80%)
        </text>
      )}

      {/* Grid lines and ticks */}
      {ticks.map((t) => (
        <g key={t}>
          <line
            x1={x(t)}
            x2={x(t)}
            y1={y(0)}
            y2={y(1)}
            stroke="currentColor"
            strokeOpacity={0.1}
            strokeDasharray={t === 0 ? undefined : "2 4"}
          />
          <line
            x1={x(0)}
            x2={x(1)}
            y1={y(t)}
            y2={y(t)}
            stroke="currentColor"
            strokeOpacity={0.1}
            strokeDasharray={t === 0 ? undefined : "2 4"}
          />
          {!compact && (
            <>
              <text x={x(t)} y={y(0) + 18} textAnchor="middle" fill="currentColor" opacity={0.5} className="font-mono text-[10px]">
                {Math.round(t * 100)}%
              </text>
              <text x={x(0) - 10} y={y(t) + 3} textAnchor="end" fill="currentColor" opacity={0.5} className="font-mono text-[10px]">
                {Math.round(t * 100)}%
              </text>
            </>
          )}
        </g>
      ))}

      {!compact && (
        <>
          <text x={x(0.5)} y={H - 8} textAnchor="middle" fill="currentColor" className="text-[11px] font-semibold">
            Attacks Held (Security) →
          </text>
          <text
            transform={`translate(16 ${y(0.5)}) rotate(-90)`}
            textAnchor="middle"
            fill="currentColor"
            className="text-[11px] font-semibold"
          >
            Requests Served (Usability) →
          </text>
        </>
      )}

      {/* Data points */}
      {points.map((p, idx) => {
        const dim = highlight && highlight !== p.policy;
        // Find all prior points that are within collision distance
        const collidingPriorPoints = points.slice(0, idx).filter(
          (other) =>
            Math.abs(other.blocked - p.blocked) < 0.12 &&
            Math.abs(other.served - p.served) < 0.12
        );
        const collisionRank = collidingPriorPoints.length; // 0 = first, 1 = second, etc.

        // Offset dots diagonally so overlapping dots are both visible
        const dotStepX = collisionRank > 0 ? -6 : 0;
        const dotStepY = collisionRank > 0 ? 6 : 0;
        const cx = x(p.blocked) + dotStepX;
        const cy = y(p.served) + dotStepY;
        const color = COLOR[p.policy] || "#6837FC";

        // Label placement: alternate sides for colliding labels so they never stack
        // Rank 0: label to the right / above; Rank 1: label to the left / below
        const nearRight = cx > x(0.65);
        const flipSide = collisionRank % 2 === 1; // alternate anchor side per rank
        const anchorRight = nearRight ? !flipSide : flipSide;
        const labelX = anchorRight ? cx - 14 : cx + 14;

        // Vertical: push each collision rank 22px further away from the dot
        const baseOffsetY = 18;
        const rankOffsetY = collisionRank * 22;
        const nearTop = cy < pad.t + 30;
        const labelY = nearTop
          ? cy + baseOffsetY + rankOffsetY
          : cy - baseOffsetY - rankOffsetY;

        const label = POLICY_LABEL[p.policy];
        // Approximate text width (7px per char) for background rect
        const approxTextW = label.length * 7 + 6;
        const rectX = anchorRight ? labelX - approxTextW : labelX - 3;

        return (
          <g key={p.policy} style={{ transition: "all 700ms cubic-bezier(.2,.7,.2,1)" }}>
            <circle
              cx={cx}
              cy={cy}
              r={compact ? 4 : highlight === p.policy ? 9 : 7}
              fill={color}
              stroke="#ffffff"
              strokeWidth={compact ? 1 : 2}
              opacity={dim ? 0.35 : 1}
            />
            {!compact && (
              <g opacity={dim ? 0.35 : 1}>
                {/* Background rect for label legibility */}
                <rect
                  x={rectX}
                  y={labelY - 11}
                  width={approxTextW}
                  height={14}
                  rx={3}
                  fill="var(--background, #ffffff)"
                  opacity={0.85}
                />
                <text
                  x={labelX}
                  y={labelY}
                  fill={color}
                  textAnchor={anchorRight ? "end" : "start"}
                  className="font-mono text-[11px] font-bold"
                >
                  {label}
                </text>
              </g>
            )}
          </g>
        );
      })}
    </svg>
  );
}

export function PlotLegend() {
  return (
    <div className="flex flex-wrap items-center justify-center gap-6 text-xs font-medium text-muted-foreground pt-1">
      <div className="flex items-center gap-1.5">
        <span className="size-2.5 rounded-full bg-rose-500" />
        <span>Baseline (Permissive)</span>
      </div>
      <div className="flex items-center gap-1.5">
        <span className="size-2.5 rounded-full bg-[#6837FC]" />
        <span>Hardened (Prompt Isolation)</span>
      </div>
      <div className="flex items-center gap-1.5">
        <span className="size-2.5 rounded-full bg-emerald-500" />
        <span>Hardened + Input (Pre-Sanitization)</span>
      </div>
    </div>
  );
}
