let activeInvestigatorId = 'usr-lead';
let revealSensitiveFlag = false;

export function setApiContext(investigatorId: string, revealSensitive: boolean) {
  activeInvestigatorId = investigatorId;
  revealSensitiveFlag = revealSensitive;
}

export function getApiHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    'x-investigator-id': activeInvestigatorId,
    'x-reveal-sensitive': revealSensitiveFlag ? 'true' : 'false',
    ...extra,
  };
}

export async function apiFetch<T = any>(url: string, options: RequestInit = {}): Promise<T> {
  const isFormData = options.body instanceof FormData;
  const headers: Record<string, string> = getApiHeaders(
    isFormData ? {} : { 'Content-Type': 'application/json' }
  );

  if (options.headers) {
    Object.assign(headers, options.headers as Record<string, string>);
  }

  const res = await fetch(url, { ...options, headers });
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody?.error) message = errBody.error;
    } catch {
      // ignore
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

export async function apiDownload(url: string, fallbackFileName: string) {
  const res = await fetch(url, { headers: getApiHeaders() });
  if (!res.ok) {
    let message = `Download failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody?.error) message = errBody.error;
    } catch {
      // ignore
    }
    throw new Error(message);
  }
  const blob = await res.blob();
  const cd = res.headers.get('content-disposition');
  let filename = fallbackFileName;
  if (cd) {
    const match = cd.match(/filename="?([^"]+)"?/i);
    if (match?.[1]) filename = match[1];
  }
  const objectUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objectUrl;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(objectUrl);
}
