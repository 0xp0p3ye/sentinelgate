import React, { useEffect, useState } from "react";
import { getScanTrace } from "../api.js";

/**
 * AgentTrace -- "model thinking" visibility (APPENDED BY A LATER TASK).
 *
 * Renders GET /scans/{scan_id}/trace: the content of agent_traces/<scan_id>.json
 * (orchestrator/report_builder.py), which now carries each agent's full real
 * phase-2 LLM tool-calling transcript (agents/base.py's AgentRunResult.transcript --
 * that field already existed; this UI, the new backend endpoint, and the one-line
 * fix to orchestrator/graph.py's _agent_run_result_to_dict are what this task adds).
 *
 * Every piece of untrusted text rendered here (an HTTP response body, a RAG chunk,
 * a model-proposed tool argument) is rendered as PLAIN TEXT ONLY -- `{value}` JSX
 * interpolation inside <pre>/<p>/<code>, never dangerouslySetInnerHTML and never a
 * markdown/HTML renderer. These bodies can legitimately contain live XSS payloads
 * reflected back from the juice-shop/DVWA sandbox targets; anything other than
 * React's own default text-escaping here would turn this dashboard into a second,
 * unintended place those payloads execute.
 */

function tryParseJson(text) {
  if (typeof text !== "string") return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

// Strips this project's own "<<<OBS_<nonce>>>\n...\n<<<END_OBS_<nonce>>>" wrapper
// (guardrails/prompt_injection.py wrap_observation) down to the inner body, for
// readability. The metadata this wrapper carries (truncated/neutralized-attempts/
// injection_suspected) is never silently dropped -- see ObservationBadges below,
// rendered alongside, every time this strip happens.
const DELIMITED_BODY_RE = /^<<<OBS_[0-9a-f]+>>>\n([\s\S]*)\n<<<END_OBS_[0-9a-f]+>>>$/;
function stripObservationDelimiters(body) {
  if (typeof body !== "string") return body;
  const match = body.match(DELIMITED_BODY_RE);
  return match ? match[1] : body;
}

/** One guardrails.prompt_injection.ObservationEnvelope.as_dict() value's safety
 * metadata, as small badges -- never hidden just because the happy path (nothing
 * truncated, nothing neutralized) is the common case. */
function ObservationBadges({ envelope }) {
  if (!envelope || typeof envelope !== "object") return null;
  const badges = [];
  if (envelope.truncated) {
    badges.push(["truncated", "This content was too long and was cut off before the model saw it."]);
  }
  if (envelope.delimiter_breakout_attempts_neutralized > 0) {
    badges.push([
      `${envelope.delimiter_breakout_attempts_neutralized} delimiter-injection attempt(s) neutralized`,
      "The target/RAG content tried to forge this project's own observation delimiters " +
        "(<<<OBS_...>>>) to break out of the untrusted-content boundary; those attempts were " +
        "stripped before the model ever saw this text.",
    ]);
  }
  if (envelope.injection_suspected) {
    badges.push(["injection suspected", envelope.screening_detail || ""]);
  }
  if (badges.length === 0) return null;
  return (
    <p className="trace-badges">
      {badges.map(([label, title]) => (
        <span className="trace-badge" title={title} key={label}>
          {label}
        </span>
      ))}
    </p>
  );
}

/** Renders a wrapped observation (the `body` + metadata shape every HTTP-response
 * and baseline/RAG-grounding observation shares) -- delimiter-stripped body, plus
 * any of this project's own known scalar "extra" fields (canary/elapsed_ms/
 * payload_count) as plain hints, never guessed at or invented for unrecognized ones.
 * The stripped body is itself usually one more layer of JSON (an HTTP response's own
 * {status_code, headers, body} or the baseline payload-results list) -- pretty-printed
 * one level deeper when it parses as such, falling back to the plain stripped text
 * otherwise (e.g. a non-JSON HTTP response body). Either way this is a display-only
 * reformat of content already fully disclosed to this dashboard's own viewer -- never
 * a second, different unwrap of what guardrails.prompt_injection.wrap_observation
 * actually wrapped (the nonce/truncation/neutralization already happened server-side,
 * before this content ever reached the browser; this only re-indents it). */
function ObservationBody({ envelope }) {
  if (!envelope || typeof envelope.body !== "string") {
    return <pre className="trace-pre">{JSON.stringify(envelope, null, 2)}</pre>;
  }
  const extras = [];
  if (envelope.canary) extras.push(`canary: ${envelope.canary}`);
  if (typeof envelope.elapsed_ms === "number") extras.push(`elapsed_ms: ${envelope.elapsed_ms.toFixed(1)}`);
  if (typeof envelope.payload_count === "number") extras.push(`payload_count: ${envelope.payload_count}`);
  const stripped = stripObservationDelimiters(envelope.body);
  const innerParsed = tryParseJson(stripped);
  const displayText = innerParsed !== null ? JSON.stringify(innerParsed, null, 2) : stripped;
  return (
    <>
      <ObservationBadges envelope={envelope} />
      {extras.length > 0 && <p className="hint">{extras.join(" | ")}</p>}
      <pre className="trace-pre">{displayText}</pre>
    </>
  );
}

/** role="assistant": free-text content (if any), then every tool call it made --
 * each shown as its tool name plus pretty-printed arguments, in the order the
 * model actually issued them. */
function AssistantTurn({ message }) {
  const toolCalls = message.tool_calls || [];
  return (
    <div className="trace-message trace-role-assistant">
      <div className="trace-message-label">Assistant</div>
      {message.content ? <p className="trace-text">{message.content}</p> : null}
      {toolCalls.map((tc) => {
        const args = tryParseJson(tc.function && tc.function.arguments);
        return (
          <div className="trace-tool-call" key={tc.id || tc.function?.name}>
            <code>
              tool call: {tc.function && tc.function.name}
              {tc.id ? ` (${tc.id})` : ""}
            </code>
            <pre className="trace-pre">
              {JSON.stringify(args !== null ? args : tc.function && tc.function.arguments, null, 2)}
            </pre>
          </div>
        );
      })}
    </div>
  );
}

/** role="tool": the observation handed back to the model for one specific
 * tool_call_id -- paired to its originating call via that same id, shown here so
 * a reader does not have to cross-reference the assistant turn above by hand. */
function ToolResultTurn({ message }) {
  const parsed = tryParseJson(message.content);
  const hasEnvelopeBody = parsed && typeof parsed === "object" && typeof parsed.body === "string";
  return (
    <div className="trace-message trace-role-tool">
      <div className="trace-message-label">
        Tool result &mdash; <code>{message.name}</code>{" "}
        <span className="hint">(answers tool call {message.tool_call_id})</span>
      </div>
      {hasEnvelopeBody ? (
        <ObservationBody envelope={parsed} />
      ) : (
        <pre className="trace-pre">{JSON.stringify(parsed !== null ? parsed : message.content, null, 2)}</pre>
      )}
    </div>
  );
}

/** role="user": the RAG-grounding/baseline-payload-results context at the start
 * of a run, or a plain-text mid-run nudge ("call one of your tools..."). */
function UserTurn({ message }) {
  const parsed = tryParseJson(message.content);
  const hasEnvelopeBody = parsed && typeof parsed === "object" && typeof parsed.body === "string";
  const observationType = parsed && typeof parsed === "object" ? parsed.observation_type : null;
  return (
    <div className="trace-message trace-role-user">
      <div className="trace-message-label">Context{observationType ? ` -- ${observationType}` : ""}</div>
      {hasEnvelopeBody ? (
        <ObservationBody envelope={parsed} />
      ) : (
        <pre className="trace-pre">{parsed !== null ? JSON.stringify(parsed, null, 2) : message.content}</pre>
      )}
    </div>
  );
}

/** One transcript entry, dispatched by role. System prompts are collapsed by
 * default via <details> -- operator-authored and rarely what a reader opens this
 * tab to check, unlike everything that follows it. */
function TranscriptMessage({ message }) {
  if (message.role === "system") {
    return (
      <details className="trace-message trace-role-system">
        <summary className="trace-message-label">System prompt</summary>
        <pre className="trace-pre">{message.content}</pre>
      </details>
    );
  }
  if (message.role === "assistant") return <AssistantTurn message={message} />;
  if (message.role === "tool") return <ToolResultTurn message={message} />;
  if (message.role === "user") return <UserTurn message={message} />;
  return (
    <div className="trace-message">
      <div className="trace-message-label">{message.role || "(unknown role)"}</div>
      <pre className="trace-pre">{JSON.stringify(message, null, 2)}</pre>
    </div>
  );
}

function HttpCallsTable({ httpCalls }) {
  if (!httpCalls || httpCalls.length === 0) {
    return <p className="hint">No HTTP calls recorded for this agent.</p>;
  }
  return (
    <table>
      <thead>
        <tr>
          <th>payload_id</th>
          <th>method</th>
          <th>url</th>
          <th>status</th>
          <th>elapsed_ms</th>
          <th>error</th>
        </tr>
      </thead>
      <tbody>
        {httpCalls.map((c, i) => (
          <tr key={i}>
            <td>
              <code>{c.payload_id}</code>
            </td>
            <td>{c.method}</td>
            <td>
              <code>{c.url}</code>
            </td>
            <td>{c.status_code ?? "(none)"}</td>
            <td>{typeof c.elapsed_ms === "number" ? c.elapsed_ms.toFixed(1) : c.elapsed_ms}</td>
            <td className="error">{c.error || ""}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** One agent's full card: identity, its own (non-authoritative) self-report,
 * budget usage, every HTTP call it made, and -- the primary content this whole
 * component exists for -- its complete phase-2 LLM tool-calling transcript. */
function AgentCard({ agent }) {
  const transcript = agent.transcript || [];
  const selfReport = agent.agent_self_report;
  return (
    <div className="pending-card trace-agent-card">
      <h4>
        {agent.vuln_class} <span className="hint">({agent.agent_id})</span>
      </h4>
      <ul>
        <li>Target: {agent.target_id}</li>
        <li>
          Stopped reason: <strong>{agent.stopped_reason}</strong>
          {agent.inconclusive_reason ? ` (${agent.inconclusive_reason})` : ""}
        </li>
        {agent.affected_endpoint && (
          <li>
            Affected endpoint: <code>{agent.affected_endpoint}</code>
          </li>
        )}
      </ul>

      {selfReport && (
        <p>
          <em>Agent's own self-report</em>{" "}
          <span className="hint">
            (NOT the authoritative verdict -- guardrails/POLICY.md Sec0: a verdict is never
            derived from an agent's own self-report; see the Findings tab for the real,
            Verifier-derived outcome)
          </span>
          : verdict_hint <strong>{selfReport.verdict_hint}</strong>, confidence_hint{" "}
          {selfReport.confidence_hint}
          <br />
          {selfReport.rationale}
        </p>
      )}

      <details>
        <summary>
          Budget usage at the point this agent finished{" "}
          <span className="hint">
            (scan-aggregate snapshot, shared across every agent in this scan -- not this agent's
            own isolated spend; guardrails/budgets.py's BudgetTracker.usage() is documented as
            scan-aggregate)
          </span>
        </summary>
        <pre className="trace-pre">{JSON.stringify(agent.budget_usage, null, 2)}</pre>
      </details>

      <details>
        <summary>HTTP calls ({(agent.http_calls || []).length})</summary>
        <HttpCallsTable httpCalls={agent.http_calls} />
      </details>

      <h5>LLM tool-calling transcript ({transcript.length} message(s))</h5>
      {transcript.length === 0 ? (
        <p className="hint">
          No transcript recorded for this agent -- either this scan predates transcript capture,
          or this agent's run never reached the adaptive LLM phase at all (see "stopped reason"
          above -- e.g. stopped_reason=budget_exhausted during phase 1, or stopped_reason=llm_error
          before phase 2 could start).
        </p>
      ) : (
        <div className="trace-transcript">
          {transcript.map((m, i) => (
            <TranscriptMessage message={m} key={i} />
          ))}
        </div>
      )}
    </div>
  );
}

function FindingOutcomesTable({ outcomes }) {
  if (!outcomes || outcomes.length === 0) return null;
  return (
    <>
      <h4>Finding outcomes (guardrails/POLICY.md Sec6.1 rule table)</h4>
      <table>
        <thead>
          <tr>
            <th>rule_id</th>
            <th>automatic_outcome</th>
            <th>effective_verdict</th>
            <th>reviewable</th>
            <th>inconclusive_reason</th>
          </tr>
        </thead>
        <tbody>
          {outcomes.map((o, i) => (
            <tr key={i}>
              <td>{o.rule_id}</td>
              <td>{o.automatic_outcome}</td>
              <td>{o.effective_verdict}</td>
              <td>{String(o.reviewable)}</td>
              <td>{o.inconclusive_reason || ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

export default function AgentTrace({ scanId }) {
  const [trace, setTrace] = useState(null);
  const [notFound, setNotFound] = useState(false);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    setNotFound(false);
    setTrace(null);
    getScanTrace(scanId)
      .then((data) => {
        if (!cancelled) setTrace(data);
      })
      .catch((err) => {
        if (cancelled) return;
        if (err.status === 404) {
          setNotFound(true);
        } else {
          setError(err.message);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [scanId]);

  if (loading) return <p>Loading agent trace...</p>;
  if (error) return <p className="error">Failed to load agent trace: {error}</p>;
  if (notFound) {
    return (
      <p className="hint">
        No agent trace recorded for this scan. Either this scan ran before transcript capture was
        added, or its <code>agent_traces/&lt;scan_id&gt;.json</code> file was never produced or
        never transferred to this dashboard -- e.g. a scan run by a separate GitHub Actions
        workflow writes this file on that runner, not here; it must be copied into this
        dashboard process's own <code>agent_traces/</code> directory (or wherever{" "}
        <code>SENTINELGATE_TRACE_DIR</code> points) before it can be read here.
      </p>
    );
  }
  if (!trace) return null;

  if (!trace.agent_run_results) {
    return (
      <div className="error">
        {trace.error ? (
          <p>This scan failed before any agent ever ran: {trace.error}</p>
        ) : (
          <>
            <p>Unrecognized agent trace shape for this scan -- showing it raw:</p>
            <pre className="trace-pre">{JSON.stringify(trace, null, 2)}</pre>
          </>
        )}
      </div>
    );
  }

  const agentResults = trace.agent_run_results;
  const agentErrors = trace.agent_errors || [];

  return (
    <section>
      {agentErrors.length > 0 && (
        <div className="security-note">
          <strong>Agent node errors:</strong>
          <ul>
            {agentErrors.map((e, i) => (
              <li key={i}>
                {e.vuln_class}: {e.error}
              </li>
            ))}
          </ul>
        </div>
      )}
      {agentResults.length === 0 ? (
        <p className="hint">No per-agent results recorded in this trace.</p>
      ) : (
        agentResults.map((agent, i) => <AgentCard agent={agent} key={i} />)
      )}
      <FindingOutcomesTable outcomes={trace.finding_outcomes} />
    </section>
  );
}
