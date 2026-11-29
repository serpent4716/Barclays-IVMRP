import React, { useState } from 'react';
import { useLocation } from 'react-router-dom';
import { useMutation } from '@tanstack/react-query';
import { Sparkles, X, Send } from 'lucide-react';
import { api } from '../api/client';

const PAGE_PROMPTS: Record<string, { label: string; prompts: string[] }> = {
  '/executive': {
    label: 'Executive Risk Posture',
    prompts: [
      'Summarize our overall risk posture and trend.',
      'Which business service has the highest exposure?',
      'What is our current SLA compliance and MTTR?',
    ],
  },
  '/overview': {
    label: 'Operational Overview',
    prompts: [
      'Which tasks are due in the next 48 hours?',
      'Are any connectors or import sources unhealthy?',
    ],
  },
  '/findings': {
    label: 'Findings & Triage',
    prompts: [
      'What are the top emergency findings right now?',
      'Which findings involve leaked secrets or KEVs?',
    ],
  },
  '/attack-paths': {
    label: 'Attack Paths & ARBAC',
    prompts: [
      'Which choke point breaks the most attack paths?',
      'Explain the highest-risk ARBAC role escalation path.',
    ],
  },
  '/remediation': {
    label: 'Remediation Tracking',
    prompts: [
      'Which fix team has the most overdue tasks?',
      'Summarize pending verification and unowned items.',
    ],
  },
  '/exceptions': {
    label: 'Risk Exceptions',
    prompts: [
      'Which approved exceptions are expiring soon?',
      'Summarize pending emergency exception requests.',
    ],
  },
};

export function AiAssistantOverlay() {
  const loc = useLocation();
  const [open, setOpen] = useState(false);
  const [question, setQuestion] = useState('');

  const ctx = PAGE_PROMPTS[loc.pathname] || {
    label: loc.pathname.replace('/', '') || 'Workspace',
    prompts: [
      'What are our top emergency risks right now?',
      'Which team has the highest workload?',
    ],
  };

  const askMut = useMutation({
    mutationFn: (q: string) =>
      api.askAi(`[Page Context: ${ctx.label} (${loc.pathname})] ${q}`),
  });

  const submit = (q: string) => {
    const trimmed = q.trim();
    if (!trimmed) return;
    setQuestion(trimmed);
    askMut.mutate(trimmed);
  };

  return (
    <>
      {open && (
        <div className="ai-popup" role="dialog" aria-label="Ask AI Assistant">
          <div className="row-gap" style={{ justifyContent: 'space-between' }}>
            <div className="row-gap">
              <Sparkles size={16} color="var(--primary)" aria-hidden="true" />
              <strong>Ask AI</strong>
              <span className="badge badge-info">{ctx.label}</span>
            </div>
            <button type="button" className="icon-btn" aria-label="Close AI assistant" onClick={() => setOpen(false)}>
              <X size={15} />
            </button>
          </div>

          <div className="row-gap">
            {ctx.prompts.map((p) => (
              <button
                key={p}
                type="button"
                className="demo-pill"
                style={{ textAlign: 'left' }}
                onClick={() => submit(p)}
              >
                {p}
              </button>
            ))}
          </div>

          <form
            onSubmit={(e: React.FormEvent) => {
              e.preventDefault();
              submit(question);
            }}
            className="row-gap"
          >
            <input
              className="input"
              style={{ flex: 1 }}
              aria-label="Ask a question about this page"
              placeholder={`Ask about ${ctx.label}...`}
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
            />
            <button type="submit" className="btn btn-primary" disabled={askMut.isPending} aria-label="Send question">
              <Send size={14} />
            </button>
          </form>

          {askMut.isPending && <div className="muted">Analyzing {ctx.label} telemetry...</div>}

          {askMut.data && (
            <div className="card" style={{ padding: 12, maxHeight: 240, overflowY: 'auto', borderLeft: '3px solid var(--primary)' }}>
              <div className="font-mono muted" style={{ marginBottom: 4 }}>
                {String(askMut.data.source || askMut.data.backend)} · {String(askMut.data.model)}
              </div>
              <p style={{ margin: 0, fontSize: 13, whiteSpace: 'pre-wrap' }}>{String(askMut.data.answer)}</p>
              {Array.isArray(askMut.data.records_used) && askMut.data.records_used.length > 0 && (
                <div className="row-gap" style={{ marginTop: 8 }}>
                  <span className="muted" style={{ fontSize: 11 }}>Records used:</span>
                  {(askMut.data.records_used as string[]).slice(0, 6).map((id) => (
                    <span key={id} className="badge badge-neutral font-mono" style={{ fontSize: 10.5 }}>{id}</span>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      <button
        type="button"
        className="ai-fab"
        onClick={() => setOpen((o) => !o)}
        aria-label="Ask AI"
      >
        <Sparkles size={16} aria-hidden="true" />
        Ask AI
      </button>
    </>
  );
}
