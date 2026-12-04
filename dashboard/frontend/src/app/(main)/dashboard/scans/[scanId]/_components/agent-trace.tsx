"use client";

import * as React from "react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  type AgentRunTrace,
  ApiError,
  getScanTrace,
  type ScanTrace,
  type TraceMessage,
  type TraceToolCall,
} from "@/lib/api";

// SECURITY: transcripts contain raw HTTP bodies from deliberately vulnerable
// targets, i.e. live XSS payloads. Render them as plain React text only --
// never through dangerouslySetInnerHTML, a markdown renderer or a highlighter.

/** guardrails/prompt_injection.py's wrapped-observation shape. */
interface Observation {
  body: string;
  observation_type?: string;
  truncated?: boolean;
  delimiter_breakout_attempts_neutralized?: number;
  injection_suspected?: boolean;
  canary?: string;
  elapsed_ms?: number;
  payload_count?: number;
}

const DELIMITED_BODY = /^<<<OBS_[0-9a-f]+>>>\n([\s\S]*)\n<<<END_OBS_[0-9a-f]+>>>$/;

function parseJson(text: unknown): unknown {
  if (typeof text !== "string") return text ?? null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function pretty(value: unknown): string {
  return typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

function isObservation(value: unknown): value is Observation {
  return typeof value === "object" && value !== null && typeof (value as Observation).body === "string";
}

function Pre({ children }: { children: string }) {
  return (
    <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted/50 p-2 font-mono text-xs">
      {children}
    </pre>
  );
}

function MessageContent({ content }: { content: unknown }) {
  const parsed = parseJson(content);
  if (!isObservation(parsed)) return <Pre>{pretty(parsed)}</Pre>;

  const neutralized = parsed.delimiter_breakout_attempts_neutralized ?? 0;
  const body = parsed.body.match(DELIMITED_BODY)?.[1] ?? parsed.body;
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap gap-1">
        {parsed.truncated && <Badge variant="outline">truncated</Badge>}
        {neutralized > 0 && <Badge variant="destructive">{neutralized} delimiter injection(s) neutralized</Badge>}
        {parsed.injection_suspected && <Badge variant="destructive">injection suspected</Badge>}
        {parsed.canary && <Badge variant="outline">canary: {parsed.canary}</Badge>}
        {parsed.elapsed_ms !== undefined && <Badge variant="outline">{parsed.elapsed_ms.toFixed(1)} ms</Badge>}
        {parsed.payload_count !== undefined && <Badge variant="outline">{parsed.payload_count} payloads</Badge>}
      </div>
      <Pre>{pretty(parseJson(body))}</Pre>
    </div>
  );
}

function ToolCall({ call }: { call: TraceToolCall }) {
  return (
    <div className="space-y-1">
      <p className="text-xs">
        Tool call: <code>{call.function?.name}</code>
      </p>
      <Pre>{pretty(parseJson(call.function?.arguments))}</Pre>
    </div>
  );
}

const ROLE_LABELS: Record<string, string> = { assistant: "Assistant", user: "Context", tool: "Tool result" };

function TranscriptMessage({ message }: { message: TraceMessage }) {
  if (message.role === "system") {
    return (
      <details className="rounded-md border p-3">
        <summary className="cursor-pointer font-medium text-sm">System prompt</summary>
        <Pre>{pretty(message.content)}</Pre>
      </details>
    );
  }
  return (
    <div className="space-y-2 rounded-md border p-3">
      <p className="font-medium text-sm">
        {ROLE_LABELS[message.role] ?? message.role}
        {message.name && <code className="ml-2 text-muted-foreground text-xs">{message.name}</code>}
      </p>
      {message.content ? <MessageContent content={message.content} /> : null}
      {message.tool_calls?.map((call, i) => (
        <ToolCall key={call.id ?? `${call.function?.name}-${i}`} call={call} />
      ))}
    </div>
  );
}

function HttpCalls({ calls }: { calls: AgentRunTrace["http_calls"] }) {
  return (
    <details>
      <summary className="cursor-pointer text-sm">HTTP calls ({calls?.length ?? 0})</summary>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Payload</TableHead>
            <TableHead>Method</TableHead>
            <TableHead>URL</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Time (ms)</TableHead>
            <TableHead>Error</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {calls?.map((call, i) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: immutable log, entries have no unique id
            <TableRow key={i}>
              <TableCell>{call.payload_id}</TableCell>
              <TableCell>{call.method}</TableCell>
              <TableCell className="max-w-md truncate font-mono text-xs" title={call.url}>
                {call.url}
              </TableCell>
              <TableCell>{call.status_code ?? "none"}</TableCell>
              <TableCell>{call.elapsed_ms?.toFixed(1)}</TableCell>
              <TableCell className="text-destructive">{call.error}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </details>
  );
}

function AgentCard({ agent }: { agent: AgentRunTrace }) {
  const transcript = agent.transcript ?? [];
  const report = agent.agent_self_report;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          {agent.vuln_class}
          <Badge variant="outline">
            stopped: {agent.stopped_reason}
            {agent.inconclusive_reason && ` (${agent.inconclusive_reason})`}
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          Target: {agent.target_id}
          {agent.affected_endpoint && ` · Endpoint: ${agent.affected_endpoint}`}
        </p>
        {report && (
          <p>
            <span className="font-medium">Agent&apos;s own opinion (not the verdict):</span> {report.verdict_hint},
            confidence {report.confidence_hint}. {report.rationale}
          </p>
        )}
        <details>
          <summary className="cursor-pointer">Budget usage (whole scan, when this agent finished)</summary>
          <Pre>{pretty(agent.budget_usage ?? {})}</Pre>
        </details>
        <HttpCalls calls={agent.http_calls} />
        <p className="font-medium">Transcript ({transcript.length} messages)</p>
        {transcript.length === 0 && (
          <p className="text-muted-foreground">
            None recorded: the scan predates transcript capture, or the agent stopped before its LLM phase.
          </p>
        )}
        {transcript.map((message, i) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: immutable log, entries have no unique id
          <TranscriptMessage key={i} message={message} />
        ))}
      </CardContent>
    </Card>
  );
}

function FindingOutcomes({ outcomes }: { outcomes: NonNullable<ScanTrace["finding_outcomes"]> }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Policy rule outcomes</CardTitle>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Rule</TableHead>
              <TableHead>Outcome</TableHead>
              <TableHead>Verdict</TableHead>
              <TableHead>Reviewable</TableHead>
              <TableHead>Inconclusive reason</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {outcomes.map((outcome, i) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: immutable log, entries have no unique id
              <TableRow key={i}>
                <TableCell>{outcome.rule_id}</TableCell>
                <TableCell>{outcome.automatic_outcome}</TableCell>
                <TableCell>{outcome.effective_verdict}</TableCell>
                <TableCell>{outcome.reviewable ? "yes" : "no"}</TableCell>
                <TableCell>{outcome.inconclusive_reason}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

/** What each agent's model saw and did (GET /scans/{scan_id}/trace). For
 * debugging only: the Findings tab holds the authoritative verdict. */
export function AgentTrace({ scanId }: { scanId: string }) {
  const [trace, setTrace] = React.useState<ScanTrace | null>(null);
  const [error, setError] = React.useState<unknown>(null);

  React.useEffect(() => {
    let cancelled = false;
    setTrace(null);
    setError(null);
    getScanTrace(scanId)
      .then((data) => !cancelled && setTrace(data))
      .catch((err) => !cancelled && setError(err));
    return () => {
      cancelled = true;
    };
  }, [scanId]);

  if (error instanceof ApiError && error.status === 404) {
    return (
      <Alert>
        <AlertTitle>No agent trace recorded for this scan</AlertTitle>
        <AlertDescription>
          Traces are read from this machine&apos;s agent_traces/ folder. If the scan ran elsewhere (e.g. GitHub
          Actions), copy its agent_traces/{scanId}.json here.
        </AlertDescription>
      </Alert>
    );
  }
  if (error) {
    return (
      <Alert variant="destructive">
        <AlertTitle>Failed to load agent trace</AlertTitle>
        <AlertDescription>{error instanceof Error ? error.message : String(error)}</AlertDescription>
      </Alert>
    );
  }
  if (!trace) return <p className="text-muted-foreground text-sm">Loading...</p>;
  if (!trace.agent_run_results) {
    return (
      <Alert variant="destructive">
        <AlertTitle>{trace.error ? "This scan failed before any agent ran" : "Unrecognized trace format"}</AlertTitle>
        <AlertDescription>
          <Pre>{trace.error ?? pretty(trace)}</Pre>
        </AlertDescription>
      </Alert>
    );
  }

  return (
    <div className="space-y-3">
      <p className="text-muted-foreground text-sm">
        What each agent&apos;s model saw and did. For debugging only: the Findings tab has the authoritative verdict.
      </p>
      {trace.agent_errors?.map((agentError) => (
        <Alert key={agentError.vuln_class} variant="destructive">
          <AlertTitle>{agentError.vuln_class} agent failed</AlertTitle>
          <AlertDescription>{agentError.error}</AlertDescription>
        </Alert>
      ))}
      {trace.agent_run_results.map((agent) => (
        <AgentCard key={agent.agent_id} agent={agent} />
      ))}
      {trace.finding_outcomes && trace.finding_outcomes.length > 0 && (
        <FindingOutcomes outcomes={trace.finding_outcomes} />
      )}
    </div>
  );
}
