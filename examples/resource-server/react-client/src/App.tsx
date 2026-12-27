import {
  PassflowEvent,
  PassflowProvider,
  type PassflowSubscriber,
  recoveryCodesFactor,
  totpFactor,
  useLogout,
  usePassflow,
  useUpgrade,
} from '@passflow/react';
import { type FC, useEffect, useState, useSyncExternalStore } from 'react';
import { ROUTES, type Route, type RouteResult, callRoute, challengeVisibility, formatAuthTime } from './api';
import { clearLog, log, onUpgradeDiagnostic, readLog, subscribeLog } from './console-log';
import { apiUrl, missingEnv, passflowAppId, passflowUrl } from './env';

// The server's default scopes. `offline` asks for the refresh token that a TOTP
// upgrade on /auth/refresh needs.
const SCOPES = ['openid', 'offline', 'email', 'profile', 'tenant:all'];

// Listed so the dialog leads with TOTP: the SDK ranks a passkey first by default.
const UPGRADE = { factors: [totpFactor, recoveryCodesFactor], onUpgradeDiagnostic };

// The provider shows this page only between a sign-in and the end of its session, so the page never sees the sign-in.
const SESSION_EVENTS = [PassflowEvent.Refresh, PassflowEvent.SignOut, PassflowEvent.SessionExpired];

const useSessionEventLog = (): void => {
  const passflow = usePassflow();

  useEffect(() => {
    // A Refresh payload carries the tokens, so only the event's name is logged.
    const subscriber: PassflowSubscriber = {
      onAuthChange: (event) => log('info', `session event: ${event}`),
    };
    passflow.subscribe(subscriber, SESSION_EVENTS);
    return () => passflow.unsubscribe(subscriber);
  }, [passflow]);
};

const SessionPanel: FC = () => {
  const { fetch: signOut, isLoading } = useLogout();
  const { enabled, status } = useUpgrade();

  useEffect(() => {
    log('info', `upgrade state: ${status}`);
  }, [status]);

  return (
    <section aria-labelledby='session-heading'>
      <h2 id='session-heading'>Session</h2>
      <dl>
        <dt>Passflow</dt>
        <dd data-testid='passflow-url'>{passflowUrl}</dd>
        <dt>API</dt>
        <dd data-testid='api-url'>{apiUrl}</dd>
        <dt>Upgrade handling</dt>
        <dd data-testid='upgrade-enabled'>{enabled ? 'installed' : 'not installed'}</dd>
        <dt>Upgrade state</dt>
        <dd role='status' data-testid='upgrade-status'>
          {status}
        </dd>
      </dl>
      <button type='button' disabled={isLoading} onClick={() => void signOut()}>
        Sign out
      </button>
    </section>
  );
};

const RouteCard: FC<{ route: Route }> = ({ route }) => {
  const passflow = usePassflow();
  const [result, setResult] = useState<RouteResult | null>(null);
  const [busy, setBusy] = useState(false);
  const name = `${route.method} ${route.path}`;

  const send = async () => {
    setBusy(true);
    try {
      setResult(await callRoute(route, passflow));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className='route' aria-label={`${name} result`} data-testid={`route-${route.id}`}>
      <button type='button' disabled={busy} aria-busy={busy} onClick={() => void send()}>
        {name}
      </button>
      <dl>
        <dt>Status</dt>
        <dd role='status' data-testid={`status-${route.id}`}>
          {busy ? 'pending' : result ? (result.status ?? 'no response') : 'not sent'}
        </dd>
        {result ? (
          <>
            <dt>Requested at</dt>
            <dd data-testid={`requested-at-${route.id}`}>{result.requestedAt}</dd>
            <dt>Credential sent</dt>
            <dd data-testid={`credential-${route.id}`}>{result.sentCredential ? 'yes' : 'no'}</dd>
            <dt>Wire statuses</dt>
            <dd data-testid={`wire-${route.id}`}>{result.wire.map(({ status }) => status).join(' -> ') || 'none'}</dd>
            <dt>WWW-Authenticate</dt>
            <dd data-testid={`challenge-${route.id}`}>{challengeVisibility(result.wire)}</dd>
            {result.outcome ? (
              <>
                <dt>Outcome</dt>
                <dd data-testid={`outcome-${route.id}`}>{result.outcome}</dd>
              </>
            ) : null}
            {route.id === 'me' ? (
              <>
                <dt>auth_time</dt>
                <dd data-testid='me-auth-time'>
                  {result.authTime === null ? 'absent' : formatAuthTime(result.authTime)}
                </dd>
              </>
            ) : null}
          </>
        ) : null}
      </dl>
      {result?.body ? <pre data-testid={`body-${route.id}`}>{result.body}</pre> : null}
    </section>
  );
};

const ConsolePane: FC = () => {
  const entries = useSyncExternalStore(subscribeLog, readLog);

  return (
    <section aria-labelledby='console-heading'>
      <h2 id='console-heading'>Console</h2>
      <button type='button' onClick={clearLog}>
        Clear console
      </button>
      <ol className='console' role='log' aria-label='Console output' data-testid='console-pane'>
        {entries.map(({ id, at, level, text }) => (
          <li key={id} data-level={level}>
            <time dateTime={at}>{at}</time> <span>{level}</span> {text}
          </li>
        ))}
      </ol>
    </section>
  );
};

const Client: FC = () => {
  useSessionEventLog();

  return (
    <main>
      <h1>Passflow resource server client</h1>
      <SessionPanel />
      <section aria-labelledby='routes-heading'>
        <h2 id='routes-heading'>Routes</h2>
        <div className='routes'>
          {ROUTES.map((route) => (
            <RouteCard key={route.id} route={route} />
          ))}
        </div>
      </section>
      <ConsolePane />
    </main>
  );
};

export const App: FC = () => {
  if (missingEnv.length > 0) {
    return (
      <main>
        <h1>Passflow resource server client</h1>
        <p role='alert' data-testid='missing-env'>
          Missing environment variables: {missingEnv.join(', ')}. See .env.example.
        </p>
      </main>
    );
  }

  // The provider asks for the sign-in itself, with the SDK's form, and renders `Client` only for a signed-in user.
  return (
    <PassflowProvider url={passflowUrl} appId={passflowAppId} scopes={SCOPES} backend={apiUrl} upgrade={UPGRADE}>
      <Client />
    </PassflowProvider>
  );
};
