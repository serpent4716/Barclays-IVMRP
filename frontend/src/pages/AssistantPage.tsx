import React, { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { api } from '../api/client';

export function AssistantPage() {
  const [question, setQuestion] = useState('What are our top emergency risks right now?');
  const askMut = useMutation({ mutationFn: () => api.askAi(question) });

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Security AI Assistant</h1>
          <p className="page-sub">Grounded answers backed by deterministic platform records</p>
        </div>
      </div>

      <form className="card" onSubmit={(e: React.FormEvent) => { e.preventDefault(); askMut.mutate(); }}>
        <div className="row-gap">
          <input
            className="input"
            style={{ flex: 1 }}
            aria-label="Ask the security assistant"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            required
          />
          <button className="btn btn-primary" type="submit" disabled={askMut.isPending}>
            {askMut.isPending ? 'Thinking...' : 'Ask'}
          </button>
        </div>
      </form>

      {askMut.data && (
        <div className="card" style={{ borderLeft: '4px solid var(--accent)' }}>
          <div className="muted" style={{ marginBottom: 8 }}>
            Backend: <strong>{String(askMut.data.source || askMut.data.backend)}</strong> ({String(askMut.data.model)})
          </div>
          <p style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{String(askMut.data.answer)}</p>
          {Array.isArray(askMut.data.records_used) && askMut.data.records_used.length > 0 && (
            <div className="row-gap" style={{ marginTop: 10 }}>
              <span className="muted">Records used:</span>
              {(askMut.data.records_used as string[]).slice(0, 8).map((id) => (
                <span key={id} className="badge badge-neutral font-mono">{id}</span>
              ))}
            </div>
          )}
        </div>
      )}
    </>
  );
}
