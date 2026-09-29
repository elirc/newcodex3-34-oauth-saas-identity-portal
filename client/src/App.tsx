const sessions = [
  { device: "Chrome on Windows", ip: "127.0.0.1", status: "Current" },
  { device: "Safari on iPhone", ip: "10.0.0.22", status: "Revoked" }
];

export default function App() {
  return (
    <main>
      <header>
        <h1>Identity Portal</h1>
        <p>Sessions, refresh tokens, MFA readiness, organization memberships.</p>
      </header>
      <section className="grid">
        <article><span>MFA</span><strong>Ready to enroll</strong></article>
        <article><span>Password reset</span><strong>Token expires in 15m</strong></article>
        <article><span>Security events</span><strong>12 this month</strong></article>
      </section>
      <section className="sessions">
        {sessions.map((session) => (
          <article key={session.device}>
            <div><strong>{session.device}</strong><span>{session.ip}</span></div>
            <em>{session.status}</em>
          </article>
        ))}
      </section>
    </main>
  );
}
