import { MCP_TOOLS } from "../../lib/landing-content";
import { Section, SectionHeading } from "./Section";

export function McpTable() {
  return (
    <Section id="mcp" className="border-t">
      <SectionHeading title="Eleven tools for your AI editor" lead="What the MCP server exposes, and when you'd reach for each one." />
      <div className="mt-10 overflow-x-auto rounded-[16px] border bg-card">
        <table className="w-full min-w-[44rem] text-sm">
          <thead>
            <tr className="border-b text-left text-xs text-muted-foreground">
              <th className="px-5 py-3 font-medium">Tool</th>
              <th className="px-5 py-3 font-medium">What it does</th>
              <th className="px-5 py-3 font-medium">Reach for it when</th>
            </tr>
          </thead>
          <tbody>
            {MCP_TOOLS.map((t) => (
              <tr key={t.name} className="border-b align-top last:border-0">
                <td className="whitespace-nowrap px-5 py-4 font-mono text-[12.5px]">{t.name}</td>
                <td className="px-5 py-4">{t.does}</td>
                <td className="px-5 py-4 text-muted-foreground">{t.when}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Section>
  );
}

