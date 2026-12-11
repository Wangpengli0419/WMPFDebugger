export const SYNTHETIC_ID = "wmpf-wx-request:";

export type ResponseContent = {
    body: string;
    base64Encoded: boolean;
};

type RequestDetails = {
    responseBody?: ResponseContent;
    postData?: string;
    readResponseBody?: () => Promise<ResponseContent | undefined>;
};

type StoredDetails = RequestDetails & {
    bytes: number;
    pendingResponseBody?: Promise<ResponseContent | undefined>;
};

type PendingRead = {
    id: string;
    entry: StoredDetails;
    resolve: (body: ResponseContent | undefined) => void;
};

const MAX_RETAINED_REQUESTS = 256;
const MAX_RETAINED_BYTES = 16 * 1024 * 1024;
const MAX_CONCURRENT_BODY_READS = 2;
const PNG_SIGNATURE = Buffer.from("89504e470d0a1a0a", "hex");

function responseBodyBytes(response: ResponseContent | undefined) {
    return typeof response?.body === "string" && typeof response.base64Encoded === "boolean"
        ? Buffer.byteLength(response.body)
        : Infinity;
}

export class RequestDetailsStore {
    private readonly entries = new Map<string, StoredDetails>();
    private readonly pendingReads = new Map<StoredDetails, PendingRead>();
    private bytes = 0;
    private activeReads = 0;

    remember(id: string, details: RequestDetails) {
        const response = details.responseBody;
        const responseBytes = responseBodyBytes(response);
        const postBytes = typeof details.postData === "string" ? Buffer.byteLength(details.postData) : Infinity;
        const responseBody = response && responseBytes <= MAX_RETAINED_BYTES
            ? { body: response.body, base64Encoded: response.base64Encoded }
            : undefined;
        const readResponseBody = responseBody ? undefined : details.readResponseBody;
        const bodyBytes = responseBody ? responseBytes : 0;
        const postData = postBytes + bodyBytes <= MAX_RETAINED_BYTES
            ? details.postData
            : undefined;

        const previous = this.entries.get(id);
        if (previous) {
            this.forget(id, previous);
        }
        if (!responseBody && !readResponseBody && postData === undefined) {
            return;
        }
        const bytes = bodyBytes + (postData === undefined ? 0 : postBytes);
        this.entries.set(id, { responseBody, readResponseBody, postData, bytes });
        this.bytes += bytes;
        while (this.entries.size > MAX_RETAINED_REQUESTS || this.bytes > MAX_RETAINED_BYTES) {
            const oldest = this.entries.entries().next().value;
            if (!oldest) {
                break;
            }
            this.forget(...oldest);
        }
    }

    private forget(id: string, entry: StoredDetails) {
        this.entries.delete(id);
        this.bytes -= entry.bytes;
        const pending = this.pendingReads.get(entry);
        if (pending) {
            this.pendingReads.delete(entry);
            pending.resolve(undefined);
        }
    }

    private queueRead(id: string, entry: StoredDetails) {
        if (entry.pendingResponseBody) {
            return entry.pendingResponseBody;
        }
        const pending = new Promise<ResponseContent | undefined>(resolve => {
            this.pendingReads.set(entry, { id, entry, resolve });
        });
        entry.pendingResponseBody = pending;
        this.startPendingReads();
        return pending;
    }

    private startPendingReads() {
        while (this.activeReads < MAX_CONCURRENT_BODY_READS) {
            const next = this.pendingReads.values().next().value;
            if (!next) {
                break;
            }
            this.pendingReads.delete(next.entry);
            this.activeReads++;
            void this.readAndCache(next);
        }
    }

    private async readAndCache({ id, entry, resolve }: PendingRead) {
        let body: ResponseContent | undefined;
        try {
            const response = await Promise.resolve().then(() => entry.readResponseBody?.());
            if (response && responseBodyBytes(response) <= MAX_RETAINED_BYTES) {
                body = { body: response.body, base64Encoded: response.base64Encoded };
                if (this.entries.get(id) === entry) {
                    this.remember(id, { responseBody: body, postData: entry.postData });
                }
            }
        } catch {
            // The source file or execution context can disappear while waiting.
        } finally {
            entry.pendingResponseBody = undefined;
            resolve(body);
            this.activeReads--;
            this.startPendingReads();
        }
    }

    reply(command: unknown) {
        if (!command || typeof command !== "object") {
            return undefined;
        }
        const { id, method, sessionId, params } = command as {
            id?: unknown; method?: unknown; sessionId?: unknown; params?: { requestId?: unknown };
        };
        const requestId = params?.requestId;
        if (typeof id !== "number" ||
                (method !== "Network.getResponseBody" && method !== "Network.getRequestPostData") ||
                typeof requestId !== "string" || !requestId.startsWith(SYNTHETIC_ID)) {
            return undefined;
        }
        const response = { id, sessionId: typeof sessionId === "string" ? sessionId : undefined };
        const details = this.entries.get(requestId);
        const isResponse = method === "Network.getResponseBody";
        const respond = (result: ResponseContent | { postData: string } | undefined) => result !== undefined
            ? { ...response, result } : {
            ...response,
            error: {
                code: -32000,
                message: isResponse ? "Response body was not retained by WMPFDebugger" :
                    "Request payload was not retained by WMPFDebugger",
            },
        };
        if (!isResponse) {
            return respond(details?.postData === undefined ? undefined : { postData: details.postData });
        }
        return details?.readResponseBody ? this.queueRead(requestId, details).then(respond)
            : respond(details?.responseBody);
    }
}

export function getPreviewResourceInfo(
    api: "request" | "downloadFile" | undefined,
    contentType: string | undefined,
    body?: ResponseContent,
    stagedPng = false,
): { type: "Image" | "Other" | "XHR"; mimeType: string } {
    const mimeType = contentType?.split(";", 1)[0].trim().toLowerCase() ?? "";
    const hasPngSignature = body?.base64Encoded && typeof body.body === "string" &&
        Buffer.from(body.body.slice(0, 12), "base64").subarray(0, 8).equals(PNG_SIGNATURE);
    if (stagedPng || hasPngSignature) {
        return { type: "Image", mimeType: "image/png" };
    }
    if (/^image\/[a-z0-9][a-z0-9!#$%&'*+.^_`|~-]*$/.test(mimeType)) {
        return { type: "Image", mimeType };
    }
    return { type: api === "downloadFile" ? "Other" : "XHR", mimeType };
}

export function makeInitiator(stack: string | undefined, scripts: ReadonlyMap<string, string>) {
    const callFrames: {
        functionName: string;
        scriptId: string;
        url: string;
        lineNumber: number;
        columnNumber: number;
    }[] = [];
    for (const line of (stack ?? "").split("\n", 24)) {
        const frame = /^\s*at\s+(.+)$/.exec(line)?.[1];
        if (!frame) {
            continue;
        }
        const named = /^(.*?) \((.+)\)$/.exec(frame);
        const position = /^(.*):(\d+):(\d+)$/.exec(named?.[2] ?? frame.replace(/^async\s+/, ""));
        if (!position) {
            continue;
        }
        const [, url, lineNumber, columnNumber] = position;
        if (!url || url === "<anonymous>" || url.startsWith("eval at ") ||
                /(?:^|[\\/])wmpf-wx-request-network\.js$/.test(url)) {
            continue;
        }
        callFrames.push({
            functionName: named?.[1] ?? "",
            scriptId: scripts.get(url) ?? "",
            url,
            lineNumber: Math.max(0, Number(lineNumber) - 1),
            columnNumber: Math.max(0, Number(columnNumber) - 1),
        });
    }
    return { type: "script" as const, stack: callFrames.length ? { callFrames } : undefined };
}

export function makeResourceTiming(
    started: number,
    finished: number,
    headersAt: number | undefined,
    profile: Record<string, number> | undefined,
    toTicks: (wall: number) => number,
) {
    const duration = Math.max(0, finished - started);
    const phase = (value: number | undefined) =>
        typeof value === "number" && value > 0 && value >= started - 5 && value <= finished + 5 ?
            Math.min(duration, Math.max(0, value - started)) :
            -1;
    const firstByte = phase(profile?.responseStart);
    const headerCallback = phase(headersAt);
    // The header callback is dispatched into JS. Prefer the native first byte for
    // the request/response boundary when it is available.
    const received = firstByte >= 0 ? firstByte : headerCallback;
    if (received < 0) {
        // DevTools can still show the total duration from loadingFinished.
        return { responseAt: finished, timing: undefined };
    }
    const pair = (start: string, end: string): [number, number] => {
        const begin = phase(profile?.[start]);
        const done = phase(profile?.[end]);
        return begin >= 0 && done > begin && done <= received ? [begin, done] : [-1, -1];
    };
    const [dnsStart, dnsEnd] = pair("domainLookUpStart", "domainLookUpEnd");
    const [connectStart, connectEnd] = pair("connectStart", "connectEnd");
    const [sslStart, sslEnd] = pair("SSLconnectionStart", "SSLconnectionEnd");
    const requestStart = phase(profile?.requestStart);
    const responseAt = started + received;
    return {
        responseAt,
        timing: {
            requestTime: toTicks(started),
            proxyStart: -1,
            proxyEnd: -1,
            dnsStart,
            dnsEnd,
            connectStart,
            connectEnd,
            sslStart,
            sslEnd,
            workerStart: -1,
            workerReady: -1,
            workerFetchStart: -1,
            workerRespondWithSettled: -1,
            sendStart: requestStart <= received ? requestStart : -1,
            sendEnd: -1,
            pushStart: 0,
            pushEnd: 0,
            receiveHeadersStart: received,
            receiveHeadersEnd: received,
        },
    };
}
