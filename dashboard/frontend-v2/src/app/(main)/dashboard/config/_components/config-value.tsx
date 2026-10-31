/** Generic, recursive read-only renderer for GET /config's response -- a
 * key/value fallback that renders ANY shape, so a future
 * guardrails/default_config.json key this component was never updated to
 * specifically label still shows up (rather than silently vanishing).
 * Ported from the existing dashboard/frontend/src/components/ConfigPage.jsx's
 * `ConfigValue`. */
export function ConfigValue({ value }: { value: unknown }) {
  if (value === null || value === undefined) return <em className="text-muted-foreground">(not set)</em>;
  if (Array.isArray(value)) {
    if (value.length === 0) return <em className="text-muted-foreground">(empty list)</em>;
    return (
      <ol className="list-decimal space-y-1 pl-5">
        {value.map((item, i) => (
          <li key={i}>{item !== null && typeof item === "object" ? <ConfigValue value={item} /> : String(item)}</li>
        ))}
      </ol>
    );
  }
  if (typeof value === "object") {
    return (
      <table className="w-full text-sm">
        <tbody>
          {Object.entries(value as Record<string, unknown>).map(([key, v]) => (
            <tr key={key} className="border-b last:border-b-0">
              <th className="text-muted-foreground w-1/3 py-1 pr-2 text-left align-top font-medium">{key}</th>
              <td className="py-1 align-top">
                {v !== null && typeof v === "object" ? <ConfigValue value={v} /> : String(v)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    );
  }
  return <code className="text-xs">{String(value)}</code>;
}
