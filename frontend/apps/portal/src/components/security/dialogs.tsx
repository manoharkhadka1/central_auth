import { useCallback, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { useMutation } from "@tanstack/react-query";
import QRCode from "qrcode";
import { AlertCircle, Check, Copy, Download, Fingerprint, Smartphone } from "lucide-react";
import { ApiError, data, publicApi, type SecurityOverview } from "@ca/api";
import { useTranslation } from "@ca/i18n";
import { Alert, Button, Dialog, DialogContent, DialogDescription, DialogTitle } from "@ca/ui";
import { Field, PasswordInput } from "../form";
import { CodeInput } from "../login/shared";
import { errorMessage } from "../../lib/errors";
import { ReauthContext } from "../../lib/security";
import { getPasskey, isCancelled, webAuthnSupported } from "../../lib/webauthn";

const cancelled = () => new ApiError(0, { code: "passkey_cancelled" });

// --- "confirm it's you" before sensitive changes ---

export function ReauthProvider({ overview, children }: { overview: SecurityOverview | undefined; children: ReactNode }) {
  const [pending, setPending] = useState<{ resolve: () => void; reject: (e: unknown) => void } | null>(null);
  const confirm = useCallback(() => new Promise<void>((resolve, reject) => setPending({ resolve, reject })), []);
  return (
    <ReauthContext.Provider value={confirm}>
      {children}
      {pending ? (
        <ReauthDialog
          overview={overview}
          onDone={() => {
            pending.resolve();
            setPending(null);
          }}
          onCancel={() => {
            pending.reject(cancelled());
            setPending(null);
          }}
        />
      ) : null}
    </ReauthContext.Provider>
  );
}

function ReauthDialog({ overview, onDone, onCancel }: { overview: SecurityOverview | undefined; onDone: () => void; onCancel: () => void }) {
  const { t } = useTranslation();
  const canPasskey = !!overview?.passkeys.length && webAuthnSupported();
  const canTotp = !!overview?.totp.enabled;
  const canPassword = overview?.has_password ?? true;
  const [mode, setMode] = useState<"password" | "totp" | "passkey">(canPassword ? "password" : canPasskey ? "passkey" : "totp");
  const [secret, setSecret] = useState("");
  const [error, setError] = useState<string>();

  const submit = useMutation({
    mutationFn: async () => {
      if (mode === "passkey") {
        const opts = data(await publicApi.POST("/account/reauth/passkey/options"));
        const credential = await getPasskey(opts);
        return data(await publicApi.POST("/account/reauth/passkey", { body: { credential } }));
      }
      const body = mode === "password" ? { method: mode, password: secret } : { method: mode, code: secret };
      return data(await publicApi.POST("/account/reauth", { body }));
    },
    onSuccess: onDone,
    onError: (e) => {
      setSecret("");
      setError(isCancelled(e) ? undefined : errorMessage(t, e));
    },
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(undefined);
    submit.mutate();
  }

  const alternatives = (
    [
      ["password", canPassword, t("portal.security.reauth.usePassword")],
      ["passkey", canPasskey, t("portal.security.reauth.passkey")],
      ["totp", canTotp, t("portal.security.reauth.totp")],
    ] as const
  ).filter(([m, ok]) => ok && m !== mode);

  return (
    <Dialog open onOpenChange={(o) => !o && onCancel()}>
      <DialogContent>
        <form onSubmit={onSubmit} className="grid gap-5 p-6">
          <div className="grid gap-1.5">
            <DialogTitle>{t("portal.security.reauth.title")}</DialogTitle>
            <DialogDescription>{t("portal.security.reauth.body")}</DialogDescription>
          </div>
          {error ? (
            <Alert tone="danger">
              <AlertCircle />
              <span>{error}</span>
            </Alert>
          ) : null}
          {mode === "password" ? (
            <Field label={t("portal.security.reauth.password")}>
              {({ id }) => <PasswordInput id={id} autoFocus autoComplete="current-password" value={secret} onChange={(e) => setSecret(e.target.value)} maxLength={512} />}
            </Field>
          ) : mode === "totp" ? (
            <Field label={t("portal.security.reauth.code")}>
              {({ id }) => <CodeInput id={id} autoFocus value={secret} onChange={(e) => setSecret(e.target.value)} />}
            </Field>
          ) : null}
          <div className="flex flex-wrap items-center justify-end gap-2">
            <Button type="button" variant="ghost" onClick={onCancel}>
              {t("portal.security.cancel")}
            </Button>
            <Button type="submit" loading={submit.isPending} disabled={mode !== "passkey" && !secret}>
              {mode === "passkey" ? <Fingerprint /> : null}
              {mode === "passkey" ? t("portal.security.reauth.passkey") : t("portal.security.reauth.confirm")}
            </Button>
          </div>
          {alternatives.length ? (
            <div className="flex flex-wrap gap-x-4 gap-y-1 border-t pt-4 text-sm">
              {alternatives.map(([m, , label]) => (
                <button
                  key={m}
                  type="button"
                  className="font-medium text-primary hover:underline"
                  onClick={() => {
                    setMode(m);
                    setSecret("");
                    setError(undefined);
                  }}
                >
                  {label}
                </button>
              ))}
            </div>
          ) : null}
        </form>
      </DialogContent>
    </Dialog>
  );
}

// --- confirmation ---

export function ConfirmDialog({
  title,
  body,
  action,
  danger,
  onConfirm,
  onClose,
}: {
  title: string;
  body: ReactNode;
  action: string;
  danger?: boolean;
  onConfirm: () => Promise<unknown>;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [error, setError] = useState<string>();
  const run = useMutation({
    mutationFn: onConfirm,
    onSuccess: onClose,
    onError: (e) => setError(isCancelled(e) ? undefined : errorMessage(t, e)),
  });
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent>
        <div className="grid gap-5 p-6">
          <div className="grid gap-1.5">
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription>{body}</DialogDescription>
          </div>
          {error ? (
            <Alert tone="danger">
              <AlertCircle />
              <span>{error}</span>
            </Alert>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={onClose}>
              {t("portal.security.cancel")}
            </Button>
            <Button variant={danger ? "destructive" : "primary"} loading={run.isPending} onClick={() => run.mutate()}>
              {action}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}

// --- recovery codes (shown once) ---

export function RecoveryCodesDialog({ codes, product, onClose }: { codes: string[]; product: string; onClose: () => void }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  const [ack, setAck] = useState(false);
  const text = codes.join("\n");

  async function copy() {
    await navigator.clipboard.writeText(text);
    setCopied(true);
  }
  function download() {
    const url = URL.createObjectURL(new Blob([`${product}\n\n${text}\n`], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `${product.replace(/[^\w-]+/g, "-").toLowerCase()}-recovery-codes.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    // Closing only through the acknowledgement: these are never shown again.
    <Dialog open onOpenChange={(o) => !o && ack && onClose()}>
      <DialogContent>
        <div className="grid gap-5 p-6">
          <div className="grid gap-1.5">
            <DialogTitle>{t("portal.security.recovery.saveTitle")}</DialogTitle>
            <DialogDescription>{t("portal.security.recovery.saveBody")}</DialogDescription>
          </div>
          <ol className="grid grid-cols-2 gap-x-6 gap-y-2 rounded-xl border bg-muted/40 p-4 font-mono text-sm tabular-nums" aria-label={t("portal.security.recovery.title")}>
            {codes.map((c) => (
              <li key={c} className="select-all">
                {c}
              </li>
            ))}
          </ol>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" onClick={() => void copy()}>
              {copied ? <Check /> : <Copy />}
              {copied ? t("portal.security.copied") : t("portal.security.copy")}
            </Button>
            <Button variant="outline" size="sm" onClick={download}>
              <Download />
              {t("portal.security.recovery.download")}
            </Button>
          </div>
          <label className="flex items-center gap-2.5 text-sm">
            <input type="checkbox" className="size-4 accent-[var(--color-primary)]" checked={ack} onChange={(e) => setAck(e.target.checked)} />
            {t("portal.security.recovery.saved")}
          </label>
          <div className="flex justify-end">
            <Button disabled={!ack} onClick={onClose}>
              {t("portal.security.close")}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}

// --- authenticator app setup ---

/** QR code as an SVG path: no data: URLs (CSP img-src) and no injected markup. */
export function QrCode({ value, label }: { value: string; label: string }) {
  const { size, d } = useMemo(() => {
    const qr = QRCode.create(value, { errorCorrectionLevel: "M" });
    const n = qr.modules.size;
    let path = "";
    for (let y = 0; y < n; y++) {
      for (let x = 0; x < n; x++) {
        if (qr.modules.get(x, y)) path += `M${x + 4} ${y + 4}h1v1h-1z`;
      }
    }
    return { size: n + 8, d: path };
  }, [value]);
  return (
    <svg viewBox={`0 0 ${size} ${size}`} role="img" aria-label={label} shapeRendering="crispEdges" className="size-48 rounded-xl border bg-white">
      <rect width={size} height={size} fill="#fff" />
      <path d={d} fill="#000" />
    </svg>
  );
}

export function TotpSetupDialog({
  secret,
  uri,
  onEnabled,
  onClose,
}: {
  secret: string;
  uri: string;
  onEnabled: (codes: string[] | undefined) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [code, setCode] = useState("");
  const [error, setError] = useState<string>();
  const [copied, setCopied] = useState(false);
  const confirm = useMutation({
    mutationFn: async () => data(await publicApi.POST("/account/totp/confirm", { body: { code } })),
    onSuccess: (r) => onEnabled(r.recovery_codes),
    onError: (e) => {
      setCode("");
      setError(errorMessage(t, e));
    },
  });
  const grouped = secret.match(/.{1,4}/g)?.join(" ") ?? secret;

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent>
        <form
          className="grid gap-5 p-6"
          onSubmit={(e) => {
            e.preventDefault();
            setError(undefined);
            confirm.mutate();
          }}
        >
          <div className="grid gap-1.5">
            <DialogTitle className="flex items-center gap-2">
              <Smartphone className="size-4 text-primary" />
              {t("portal.security.totp.setupTitle")}
            </DialogTitle>
            <DialogDescription>{t("portal.security.totp.scan")}</DialogDescription>
          </div>
          <div className="grid justify-items-center gap-3">
            <QrCode value={uri} label={t("portal.security.totp.scan")} />
            <p className="text-xs text-muted-foreground">{t("portal.security.totp.manual")}</p>
            <div className="flex items-center gap-2">
              <code className="rounded-md bg-muted px-2.5 py-1.5 font-mono text-sm tracking-wider" data-testid="totp-secret">
                {grouped}
              </code>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                aria-label={t("portal.security.copy")}
                onClick={() => void navigator.clipboard.writeText(secret).then(() => setCopied(true))}
              >
                {copied ? <Check /> : <Copy />}
              </Button>
            </div>
          </div>
          {error ? (
            <Alert tone="danger">
              <AlertCircle />
              <span>{error}</span>
            </Alert>
          ) : null}
          <Field label={t("portal.security.totp.code")}>
            {({ id }) => <CodeInput id={id} value={code} onChange={(e) => setCode(e.target.value)} />}
          </Field>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={onClose}>
              {t("portal.security.cancel")}
            </Button>
            <Button type="submit" loading={confirm.isPending} disabled={!code.trim()}>
              {t("portal.security.totp.enable")}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
