/// <reference types="node" />

import { EventEmitter } from "events";
//import * as http from "http";

type Qop = "auth" | "none";
type Algorithm = "MD5" | "MD5-sess" | "SHA-256" | "SHA-256-sess" | "MD5-newcompat" | "MD5-sess-newcompat";

interface ReqObj {
  "user"?: string | undefined,
  "headers": {
    "accept": string,
    "accept-encoding": string,
    "content-type": string,
    "user-agent": string,
    "x-forwarded-for": string,
    "x-forwarded-proto": string,
    "x-request-id": string,
    "authorization": string
  },
  "method": string
}

declare class ResObj {
  headers: Array<any>[];
  data: {
    message: string,
    timestamp: number
  };
  statusCode: number;
  ended: boolean;
  callback: Function | null;

  constructor();
  get sendableresponse(): {
    headers: Object,
    statusCode: number,
    body: {
      message: string,
      timestamp: number
    }
  };
  end(chunk?: string | null, encoding?: any, callback?: any): void;
  setHeader(name: string, value: string | string[]): void;
  writeHead(statusCode: number, statusMessage?: any, headers?: any): void;
  ends(): Promise<boolean>;
}

type CheckedRequestListener = (
    req: ReqObj & { user?: string | undefined },
    res: ResObj
) => void;
type BasicChecker = (username: string, password: string, callback: (isAuthorized: boolean) => void) => void;
type DigestChecker = (username: string, callback: (hash?: string) => void) => void;

interface BasicResult<T extends boolean = boolean> {
    user?: string | undefined;
    pass?: T | undefined;
}
type DigestResult<T extends boolean = boolean> = BasicResult<T> & {
    stale?: true | undefined;
};
type ResultEmitter = (result: BasicResult | DigestResult | Error) => void;

type Nonce = [string, number, number];

interface ClientOptions {
    username: string;
    realm: string;
    nonce: string;
    uri: string;
    algorithm: Algorithm;
    response: string;
    qop?: "auth" | undefined;
    nc?: string | undefined;
    cnonce?: string | undefined;
}

interface BasicOptions {
    /**
     * Authentication realm, by default it is 'users'.
     * @default 'users'
     */
    realm?: string | undefined;

    /**
     * File where user details are stored.
     * - Line format is {user:pass} or {user:passHash} for basic access.
     * - Line format is {user:realm:passHash} for digest access.
     */
    file?: string | undefined;

    /**
     * Message for failed authentication 401 page.
     * @default '401 Unauthorized'
     */
    msg401?: string | undefined;

    /**
     * Message for failed authentication 407 page.
     * @default '407 Proxy authentication required
     */
    msg407?: string | undefined;

    /**
     * Content type for failed authentication page.
     * @default 'text/plain'
     */
    contentType?: string | undefined;

    /**
     * Set this to true, if you want to use it with http-proxy (https://github.com/http-party/node-http-proxy).
     * @default false
     */
    proxy?: boolean | undefined;

    /**
     * Set this to true, if you don't want req.user to be filled with authentication info.
     */
    skipUser?: boolean | undefined;
}

type DigestOptions = BasicOptions & {
    /**
     * Quality of protection that is used only for digest access authentication
     * - 'auth' is set by default.
     * - 'none' this option is disabling protection.
     * @default 'auth
     */
    qop?: Qop | undefined;

    /**
     * Algorithm that will be used only for digest access authentication.
     * 'MD5' or 'MD5-sess' can be set.
     * @default 'MD5'
     */
    algorithm?: Algorithm | undefined;
};

declare abstract class Base extends EventEmitter {
    constructor(options: BasicOptions, checker?: BasicChecker | DigestChecker);

    on(event: "success", callback: (result: BasicResult<true> | DigestResult<true>) => void): this;
    on(event: "fail", callback: (result: BasicResult<false> | DigestResult<false>) => void): this;
    on(event: "error", callback: (err: Error) => void): this;

    check(callback?: CheckedRequestListener): CheckedRequestListener;
    abstract processLine(userLine: string): void;
    abstract parseAuthorization(header: string): string | ClientOptions | undefined;
    abstract findUser(
        req: ReqObj,
        hashOrClientOptions: string | ClientOptions,
        callback: ResultEmitter,
    ): void;
    abstract generateHeader(result?: DigestResult): string;
    private ask(res: ResObj, result: BasicResult | DigestResult): void;
    private isAuthenticated(req: ReqObj, callback: ResultEmitter): void;
    private loadUsers(): void;
}

declare class Basic extends Base {
    constructor(options: BasicOptions, checker?: BasicChecker);

    private validate(hash: string, password: string): boolean;

    processLine(userLine: string): void;
    generateHeader(): string;
    parseAuthorization(header: string): string | undefined;
    findUser(req: ReqObj, hash: string, callback: ResultEmitter): void;
}

declare class Digest extends Base {
    constructor(options: DigestOptions, checker?: DigestChecker);

    private nonces: Nonce[];
    private validate(ha2: string, clientOptions: ClientOptions, hash: string): boolean;
    private removeNonces(nonces: Nonce[]): void;
    private validateNonce(nonce: string, qop: Qop, nc: string): boolean;
    private askNonce(): string;

    processLine(userLine: string): void;
    generateHeader(result: DigestResult): string;
    parseAuthorization(header: string): string | undefined;
    findUser(req: ReqObj, clientOptions: ClientOptions, callback: ResultEmitter): void;
}

declare function basic(options: BasicOptions, checker?: BasicChecker): Basic;
declare function digest(options: DigestOptions, checker?: DigestChecker): Digest;

export { basic, BasicChecker, BasicOptions, digest, DigestChecker, DigestOptions };
