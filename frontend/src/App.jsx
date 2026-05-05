import React, { useState, useEffect } from 'react';
import axios from 'axios';
import './App.css';

const App = () => {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const response = await axios.get('http://localhost:5000/api/report');
        setData(response.data);
        setLoading(false);
      } catch (err) {
        setError("Could not connect to server. Ensure backend is running.");
        setLoading(false);
      }
    };
    fetchData();
  }, []);

  if (loading) return <div className="loading">Loading Security Report...</div>;
  if (error) return <div className="container"><div className="error">{error}</div></div>;

  return (
    <div className="container">
      <header>
        <h1>Security Analysis Dashboard</h1>
      </header>

      <section className="card">
        <h2>Overall Summary</h2>
        <div className="stats-grid">
          <div className="stat-item">
            <span className="stat-value" style={{ color: 'var(--success)' }}>{data.totalSuccessfulLogins}</span>
            <span className="stat-label">Successful Logins</span>
          </div>
          <div className="stat-item">
            <span className="stat-value" style={{ color: 'var(--danger)' }}>{data.totalFailedLogins}</span>
            <span className="stat-label">Failed Attempts</span>
          </div>
        </div>
      </section>

      <section className="card">
        <h2>Risk Assessment</h2>
        {Object.entries(data.userRiskScores).map(([user, score]) => (
          <div key={user} className="list-item">
            <span>{user}</span>
            <span className={`badge ${score > 5 ? 'badge-danger' : score > 2 ? 'badge-warning' : 'badge-success'}`}>
              Score: {score}
            </span>
          </div>
        ))}
      </section>

      <section className="card">
        <h2>Suspicious Activity</h2>
        {Object.keys(data.suspiciousUsersDetected).length > 0 ? (
          Object.entries(data.suspiciousUsersDetected).map(([user, threat]) => (
            <div key={user} className="list-item">
              <strong>{user}</strong>
              <span style={{ color: 'var(--danger)', fontSize: '0.875rem' }}>{threat}</span>
            </div>
          ))
        ) : (
          <p>No suspicious behavior detected.</p>
        )}
      </section>

      <section className="card">
        <h2>High Risk Users</h2>
        <ul>
          {data.highRiskUsers.map(user => (
            <li key={user}>{user}</li>
          ))}
        </ul>
      </section>

      <section className="card">
        <h2>Recommended Actions</h2>
        <ul>
          {data.recommendations.map((rec, i) => (
            <li key={i}>{rec}</li>
          ))}
        </ul>
      </section>
    </div>
  );
};

export default App;
