import React, { useEffect, useRef, useState } from 'react';

const STORAGE_KEY = 'urlscanner.history.v1';

function isValidUrl(value) {
  try {
    const u = new URL(value.trim());
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

function UrlScanner() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [showScreenshot, setShowScreenshot] = useState(true);

  const resultRef = useRef(null);

  // Load history
  useEffect(() => {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) setHistory(JSON.parse(raw));
  }, []);

  // Save history
  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(history.slice(0, 10)));
  }, [history]);

  const handleScan = async (e) => {
    e.preventDefault();
    setError('');
    setResult(null);

    if (!isValidUrl(url)) {
      setError('Please enter a valid http/https URL.');
      return;
    }

    setLoading(true);

    try {
      const resp = await fetch(process.env.REACT_APP_WEBHOOK_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
      });

      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);

      const data = await resp.json();
      setResult(data);
      setShowScreenshot(true);

      setHistory((h) => [
        { url, when: new Date().toISOString(), result: data },
        ...h
      ]);

      requestAnimationFrame(() => resultRef.current?.focus());
    } catch (err) {
      setError(err.message || 'Scan failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="scanner-container">
      <h1>URL Security Scanner</h1>

      <form className="url-form" onSubmit={handleScan}>
        <input
          className="url-input"
          placeholder="https://example.com"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          disabled={loading}
        />
        <button className="scan-button" disabled={loading}>
          {loading ? 'Scanning…' : 'Scan URL'}
        </button>
      </form>

      {error && <div className="error">{error}</div>}

      <div ref={resultRef} tabIndex={-1}>
        {result && (
          <div className="result-card">
            <h2>Scan Results</h2>

            <div className="verdict-box">
              <div><strong>Verdict:</strong> {result.verdict}</div>

              <div className="result-grid">
                <div>
                  <strong>Risk Score</strong>
                  <div>{result.risk_score}</div>
                </div>
                <div>
                  <strong>Confidence</strong>
                  <div>{result.confidence}</div>
                </div>
                <div>
                  <strong>Detections</strong>
                  <div>
                    {result.malicious_count} / {result.total_engines}
                  </div>
                </div>
              </div>
            </div>

            <div className="section-divider" />

            {result.screenshot?.available && (
              <div className="screenshot-section">
                <div
                  className="screenshot-header"
                  onClick={() => setShowScreenshot((v) => !v)}
                >
                  <h3>Website Screenshot</h3>
                  <span className="toggle-text">
                    {showScreenshot ? 'Hide' : 'Show'}
                  </span>
                </div>

                {showScreenshot && (
                  <>
                    <div className="section-divider" style={{ margin: '12px 0' }} />
                    <img
                      src={result.screenshot.image_url}
                      alt="Website Screenshot"
                      loading="lazy"
                    />
                  </>
                )}
              </div>
            )}

            {Array.isArray(result.detections) && result.detections.length > 0 && (
              <>
                <div className="section-divider" />
                <h3>Detected By</h3>
                <ul>
                  {result.detections.map((d, i) => (
                    <li key={i}>
                      {d.engine} → {d.result} ({d.threat_type})
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>
        )}
      </div>

      <div className="history-section">
        <div className="section-divider" />
        <h3>History</h3>

        {history.length === 0 ? (
          <div className="no-history">No recent scans.</div>
        ) : (
          history.map((h, i) => (
            <div key={i} className="history-row">
              <button
                className="scan-button"
                onClick={() => {
                  setUrl(h.url);
                  setResult(h.result);
                  setShowScreenshot(true);
                }}
              >
                {h.url}
              </button>
              <small>{new Date(h.when).toLocaleString()}</small>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export default UrlScanner;
