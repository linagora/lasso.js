/**
 * Express middleware for SAML Service Provider
 *
 * Copyright (c) LINAGORA <https://linagora.com>
 * License: GPL-2.0-or-later
 */

import * as lasso from "./index";
import type { Request, Response, NextFunction, Router } from "express";
import * as crypto from "crypto";

/**
 * Session data for SAML operations
 */
interface SamlSessionData {
  samlLoginState?: {
    relayState: string;
    nonce: string;
    timestamp: number;
    /** Dump of the login, to check that the response matches the request */
    login: string;
  };
  /** Dump of the Lasso session, needed by the logout */
  samlSession?: string;
  samlNameId?: string;
  samlNameIdFormat?: lasso.NameIdFormatType;
  [key: string]: unknown;
}

/**
 * Express session interface
 */
interface ExpressSession extends SamlSessionData {
  regenerate(callback: (err: Error | null) => void): void;
}

// Session of the request, whatever the session middleware and its types
function getSession(req: Request): ExpressSession | undefined {
  return (req as unknown as { session?: ExpressSession }).session;
}

/**
 * Escape HTML special characters to prevent XSS
 * @internal Exported for testing
 */
export function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#x27;");
}

/**
 * Validate redirect URL to prevent open redirect attacks
 * @internal Exported for testing
 */
export function isValidRedirectUrl(url: string, allowedHosts?: string[]): boolean {
  // Browsers read "\\" as "/" and ignore control characters: "/\\evil.com" and
  // "/\t/evil.com" are protocol-relative URLs
  // eslint-disable-next-line no-control-regex
  if (/[\\\u0000-\u001f]/.test(url)) {
    return false;
  }
  // Allow relative URLs (but not protocol-relative)
  if (url.startsWith("/") && !url.startsWith("//")) {
    return true;
  }
  // If allowed hosts are configured, check against them
  if (allowedHosts?.length) {
    try {
      const parsed = new URL(url);
      return (
        ["http:", "https:"].includes(parsed.protocol) &&
        allowedHosts.includes(parsed.host)
      );
    } catch {
      return false;
    }
  }
  // By default, reject absolute URLs
  return false;
}

/**
 * SAML SP middleware configuration
 */
export interface SamlSpConfig {
  /** SP metadata XML string or path to file */
  spMetadata: string;
  /** SP private key PEM string or path to file */
  spKey: string;
  /** SP certificate PEM string or path to file */
  spCert: string;
  /** IdP metadata XML string or path to file */
  idpMetadata: string;
  /** IdP entity ID (extracted from metadata if not provided) */
  idpEntityId?: string;

  /**
   * Called when user is authenticated successfully
   * @param user - User information from SAML assertion
   * @param req - Express request
   * @returns User object to store in session, or Promise
   */
  onAuth: (
    user: SamlUser,
    req: Request
  ) => unknown | Promise<unknown>;

  /**
   * Called when the local session is closed: by `/logout`, before the
   * redirection to the IdP, or by a logout request of the IdP
   * @param req - Express request
   */
  onLogout?: (req: Request) => void | Promise<void>;

  /**
   * Tell if the user is logged in, when `/logout` is called. The NameID sent to
   * the IdP is always the one it gave at login
   * @param req - Express request
   * @returns NameID string or null if not logged in
   */
  getNameId?: (req: Request) => string | null;

  /**
   * Unused: the session index given by the IdP at login is sent
   * @deprecated
   * @param req - Express request
   * @returns Session index string or null
   */
  getSessionIndex?: (req: Request) => string | null;

  /** Base path for SAML routes (default: '/saml') */
  basePath?: string;

  /** Session property name to store user (default: 'user') */
  sessionProperty?: string;

  /**
   * Algorithm used to sign messages (default: RSA-SHA256). Use
   * SignatureMethod.RSA_SHA1 only for an IdP which supports nothing else
   */
  signatureMethod?: lasso.SignatureMethod;

  /** NameID format to request (default: the one of the SP metadata) */
  nameIdFormat?: string;

  /** Authentication context class (default: chosen by the IdP) */
  authnContext?: string;

  /** Force authentication even if already logged in at IdP */
  forceAuthn?: boolean;

  /** Request passive authentication (no user interaction) */
  isPassive?: boolean;

  /** Default redirect URL after login (default: '/') */
  defaultRedirectUrl?: string;

  /** Default redirect URL after logout (default: '/') */
  logoutRedirectUrl?: string;

  // Security options

  /** Allowed hosts for redirects (default: none, only relative URLs allowed) */
  allowedRedirectHosts?: string[];
  /** Maximum age of SAML state in ms (default: 300000 = 5 minutes) */
  stateMaxAge?: number;
  /** Regenerate session after authentication (default: true) */
  regenerateSession?: boolean;
}

/**
 * User information extracted from SAML assertion
 */
export interface SamlUser {
  /** NameID value */
  nameId: string;
  /** NameID format */
  nameIdFormat: string;
  /** Session index from IdP */
  sessionIndex?: string;
  /** Additional attributes from assertion */
  attributes: Record<string, string | string[]>;
  /** Raw assertion XML (if available) */
  assertionXml?: string;
}

/**
 * Extended Express Request with SAML data
 */
export interface SamlRequest extends Request {
  samlUser?: SamlUser;
  samlLogoutRequest?: {
    nameId: string;
    sessionIndex?: string;
  };
}

// Helper to read file or return string as-is
async function readFileOrString(value: string): Promise<string> {
  // If it looks like content (not a path), return as-is
  if (value.includes("-----BEGIN") || value.includes("<?xml") || value.includes("<")) {
    return value;
  }

  const fs = await import("fs");
  const pathModule = await import("path");

  // Resolve and normalize the path
  const resolved = pathModule.resolve(value);

  // Security: Ensure the path doesn't traverse outside cwd
  const cwd = process.cwd();
  const relative = pathModule.relative(cwd, resolved);
  if (relative.startsWith("..") || pathModule.isAbsolute(relative)) {
    throw new Error("Path traversal detected: path must be within working directory");
  }

  return fs.promises.readFile(resolved, "utf-8");
}

// Extract entity ID from metadata
function extractEntityId(metadata: string): string | null {
  const match = metadata.match(/entityID="([^"]+)"/);
  return match ? match[1] : null;
}

/**
 * Convert attributes to an object: a string for a single value, else an array
 */
function attributesToObject(
  attributes: lasso.SamlAttribute[]
): Record<string, string | string[]> {
  const values = new Map<string, string[]>();
  for (const attribute of attributes) {
    values.set(attribute.name, [
      ...(values.get(attribute.name) ?? []),
      ...attribute.values,
    ]);
  }
  // fromEntries() defines own properties, even for "__proto__"
  return Object.fromEntries(
    [...values].map(([name, list]) => [name, list.length === 1 ? list[0] : list])
  );
}

/**
 * Send a SAML message through the browser: redirection or auto-submitted form
 */
function sendMessage(
  res: Response,
  field: "SAMLRequest" | "SAMLResponse",
  result: lasso.MessageResult,
  relayState?: string | null
): void {
  if (!result.responseBody) {
    res.redirect(result.responseUrl);
    return;
  }
  const relayStateInput = relayState
    ? `<input type="hidden" name="RelayState" value="${escapeHtml(relayState)}" />`
    : "";
  res.send(`
    <!DOCTYPE html>
    <html>
    <head><title>SAML</title></head>
    <body onload="document.forms[0].submit()">
      <noscript><p>JavaScript is disabled. Click the button to continue.</p></noscript>
      <form method="POST" action="${escapeHtml(result.responseUrl)}">
        <input type="hidden" name="${field}" value="${escapeHtml(result.responseBody)}" />
        ${relayStateInput}
        <noscript><input type="submit" value="Continue" /></noscript>
      </form>
    </body>
    </html>
  `);
}

/**
 * Start a request using HTTP-Redirect, or HTTP-POST if the IdP only supports it
 */
function withSupportedMethod<T>(start: (method: lasso.HttpMethod) => T): T {
  try {
    return start(lasso.HttpMethod.REDIRECT);
  } catch (err) {
    try {
      return start(lasso.HttpMethod.POST);
    } catch {
      throw err;
    }
  }
}

/**
 * Create Express router with SAML SP endpoints
 *
 * @example
 * ```typescript
 * import express from 'express';
 * import session from 'express-session';
 * import { createSamlSp } from 'lasso.js/express';
 *
 * const app = express();
 * app.use(session({ secret: 'secret', resave: false, saveUninitialized: true }));
 *
 * app.use('/saml', createSamlSp({
 *   spMetadata: './sp-metadata.xml',
 *   spKey: './sp-key.pem',
 *   spCert: './sp-cert.pem',
 *   idpMetadata: './idp-metadata.xml',
 *   onAuth: (user, req) => {
 *     return { id: user.nameId, email: user.attributes.email };
 *   }
 * }));
 *
 * // Routes created:
 * // GET  /saml/metadata - SP metadata
 * // GET  /saml/login    - Initiate login
 * // POST /saml/acs      - Assertion Consumer Service
 * // GET  /saml/logout   - Initiate logout
 * // GET  /saml/slo      - Single Logout Service (HTTP-Redirect)
 * // POST /saml/slo      - Single Logout Service (HTTP-POST)
 * ```
 *
 * Use a server-side session store: the SAML session is too big for a cookie.
 * Responses of the IdP are cross-site POST requests: the session cookie needs
 * `sameSite: "none"` and `secure: true`.
 */
export function createSamlSp(config: SamlSpConfig): Router {
  // Lazy import express to avoid requiring it as a dependency
   
  const express = require("express");
  const router: Router = express.Router();

  const sessionProperty = config.sessionProperty || "user";
  const defaultRedirectUrl = config.defaultRedirectUrl || "/";
  const logoutRedirectUrl = config.logoutRedirectUrl || "/";

  // Security settings
  const allowedRedirectHosts = config.allowedRedirectHosts;
  const stateMaxAge = config.stateMaxAge ?? 300000; // 5 minutes default
  const regenerateSession = config.regenerateSession !== false; // true by default

  // Server instance (initialized lazily)
  let server: lasso.Server | null = null;
  let spMetadataXml: string | null = null;
  let initPromise: Promise<void> | null = null;

  // Initialize server
  async function initServer(): Promise<void> {
    if (server) {return;}

    if (!lasso.isInitialized()) {
      lasso.init();
    }

    const [spMeta, spKeyPem, spCertPem, idpMeta] = await Promise.all([
      readFileOrString(config.spMetadata),
      readFileOrString(config.spKey),
      readFileOrString(config.spCert),
      readFileOrString(config.idpMetadata),
    ]);

    spMetadataXml = spMeta;
    const newServer = lasso.Server.fromBuffers(spMeta, spKeyPem, spCertPem);

    if (config.signatureMethod !== undefined) {
      newServer.signatureMethod = config.signatureMethod;
    }

    // Add IdP as provider
    const idpEntityId = config.idpEntityId || extractEntityId(idpMeta);
    if (!idpEntityId) {
      throw new Error("Could not extract IdP entity ID from metadata");
    }
    newServer.addProviderFromBuffer(idpEntityId, idpMeta);
    server = newServer;
  }

  // Ensure server is initialized
  async function ensureInit(): Promise<void> {
    if (!initPromise) {
      initPromise = initServer().catch((err) => {
        // Retry at next request
        initPromise = null;
        throw err;
      });
    }
    await initPromise;
  }

  // Close the local session
  async function closeSession(req: Request): Promise<void> {
    try {
      if (config.onLogout) {
        await config.onLogout(req);
      }
    } finally {
      // onLogout may have destroyed or replaced the session
      const session = getSession(req);
      if (session) {
        delete session[sessionProperty];
        delete session.samlNameId;
        delete session.samlNameIdFormat;
        delete session.samlSession;
      }
    }
  }

  // Middleware to ensure initialization
  const initMiddleware = async (
    _req: Request,
    _res: Response,
    next: NextFunction
  ): Promise<void> => {
    try {
      await ensureInit();
      next();
    } catch (err) {
      next(err);
    }
  };

  router.use(initMiddleware);

  // GET /metadata - Return SP metadata
  router.get("/metadata", (_req: Request, res: Response) => {
    res.type("application/xml").send(spMetadataXml);
  });

  // GET /login - Initiate SAML login
  router.get("/login", async (req: Request, res: Response, next: NextFunction) => {
    try {
      if (!server) {throw new Error("Server not initialized");}
      const spServer = server;

      const session = getSession(req);
      if (!session) {
        throw new Error("A session middleware is required");
      }

      // Where to redirect after login
      const returnTo = req.query.returnTo;
      // Security: Validate redirect URL to prevent open redirect
      const relayState =
        typeof returnTo === "string" &&
        isValidRedirectUrl(returnTo, allowedRedirectHosts)
          ? returnTo
          : defaultRedirectUrl;

      const nonce = crypto.randomUUID();
      const { login, result } = withSupportedMethod((method) => {
        const login = new lasso.Login(spServer);
        login.initAuthnRequest(undefined, method);
        login.setAuthnRequestOptions({
          forceAuthn: config.forceAuthn,
          isPassive: config.isPassive,
          nameIdFormat: config.nameIdFormat,
          authnContext: config.authnContext,
        });
        // Must be set before building the message: it is signed
        login.relayState = nonce;
        return { login, result: login.buildAuthnRequestMsg() };
      });

      // Store login state in session for later validation (CSRF protection)
      session.samlLoginState = {
        relayState,
        nonce,
        timestamp: Date.now(),
        login: login.dump(),
      };

      sendMessage(res, "SAMLRequest", result, nonce);
    } catch (err) {
      next(err);
    }
  });

  // POST /acs - Assertion Consumer Service (receive SAML response)
  router.post("/acs", express.urlencoded({ extended: false }), async (
    req: Request,
    res: Response,
    next: NextFunction
  ) => {
    try {
      if (!server) {throw new Error("Server not initialized");}

      const samlResponse = req.body.SAMLResponse;
      const session = getSession(req);

      if (!samlResponse) {
        res.status(400).send("Missing SAMLResponse");
        return;
      }

      // Security: Validate SAML state (CSRF protection)
      const storedState = session?.samlLoginState;
      if (!storedState || Date.now() - storedState.timestamp > stateMaxAge) {
        res.status(400).send("SAML state expired or missing");
        return;
      }

      // Security: Validate nonce. It may be missing since some IdPs don't send
      // RelayState back: the response is then only bound by its InResponseTo
      const nonce = req.body.RelayState;
      if (nonce && nonce !== storedState.nonce) {
        res.status(400).send("Invalid SAML state: nonce mismatch");
        return;
      }

      // Security: a state can be used only once
      delete session.samlLoginState;

      // Security: continue the login, to check that the response matches the
      // request
      const login = new lasso.Login(server, storedState.login);

      // Process the SAML response
      login.processResponseMsg(samlResponse);

      // Security: Accept the SSO to complete validation
      login.acceptSso();

      // Extract user information
      const nameId = login.nameId;
      const nameIdFormat = (login.nameIdFormat || lasso.NameIdFormat.UNSPECIFIED) as lasso.NameIdFormatType;

      if (!nameId) {
        throw new Error("No NameID in SAML response");
      }

      // Build user object
      const samlUser: SamlUser = {
        nameId,
        nameIdFormat,
        sessionIndex: login.sessionIndex ?? undefined,
        attributes: attributesToObject(login.attributes),
      };

      // Call onAuth callback
      const user = await config.onAuth(samlUser, req);

      // Security: Regenerate session to prevent session fixation
      if (regenerateSession && typeof session.regenerate === "function") {
        await new Promise<void>((resolve, reject) => {
          session.regenerate((err) => (err ? reject(err) : resolve()));
        });
      }

      // regenerate() replaces req.session
      const newSession = getSession(req);
      if (!newSession) {
        throw new Error("Session lost");
      }
      newSession[sessionProperty] = user;
      newSession.samlNameId = nameId;
      newSession.samlNameIdFormat = nameIdFormat;
      newSession.samlSession = login.session?.dump() ?? undefined;

      // Redirect to original destination
      res.redirect(storedState.relayState);
    } catch (err) {
      next(err);
    }
  });

  // GET /logout - Initiate SAML logout
  router.get("/logout", async (req: Request, res: Response, next: NextFunction) => {
    try {
      if (!server) {throw new Error("Server not initialized");}
      const spServer = server;

      const samlSession = getSession(req)?.samlSession;
      const loggedIn = !config.getNameId || config.getNameId(req);

      // The local session is closed even if the IdP never answers
      await closeSession(req);

      if (!samlSession || !loggedIn) {
        res.redirect(logoutRedirectUrl);
        return;
      }

      let result: lasso.MessageResult;
      try {
        result = withSupportedMethod((method) => {
          const logout = new lasso.Logout(spServer);
          logout.session = lasso.Session.fromDump(samlSession);
          logout.initRequest(undefined, method);
          return logout.buildRequestMsg();
        });
      } catch {
        // The IdP has no usable logout service: the logout is only local
        res.redirect(logoutRedirectUrl);
        return;
      }
      sendMessage(res, "SAMLRequest", result);
    } catch (err) {
      next(err);
    }
  });

  // Single Logout Service: receive a logout request or response
  async function handleSlo(
    req: Request,
    res: Response,
    message: { request?: string; response?: string; relayState?: string }
  ): Promise<void> {
    if (!server) {throw new Error("Server not initialized");}

    if (message.response) {
      // Response to our request. Its status doesn't matter, neither its
      // signature: the local session is already closed
      res.redirect(logoutRedirectUrl);
      return;
    }

    if (!message.request) {
      res.status(400).send("Missing SAMLRequest or SAMLResponse");
      return;
    }

    // Logout request from the IdP
    const logout = new lasso.Logout(server);
    logout.processRequestMsg(message.request);
    if (message.relayState) {
      logout.relayState = message.relayState;
    }

    const samlSession = getSession(req)?.samlSession;
    if (samlSession) {
      logout.session = lasso.Session.fromDump(samlSession);
    }

    // Security: the request must match the user of this session
    let valid = true;
    try {
      logout.validateRequest();
    } catch {
      // The response will report the failure to the IdP
      valid = false;
    }
    if (valid) {
      await closeSession(req);
    }

    sendMessage(res, "SAMLResponse", logout.buildResponseMsg(), message.relayState);
  }

  const stringOrUndefined = (value: unknown): string | undefined =>
    typeof value === "string" ? value : undefined;

  // POST /slo - Single Logout Service (HTTP-POST binding)
  router.post("/slo", express.urlencoded({ extended: false }), async (
    req: Request,
    res: Response,
    next: NextFunction
  ) => {
    try {
      await handleSlo(req, res, {
        request: stringOrUndefined(req.body.SAMLRequest),
        response: stringOrUndefined(req.body.SAMLResponse),
        relayState: stringOrUndefined(req.body.RelayState),
      });
    } catch (err) {
      next(err);
    }
  });

  // GET /slo - Single Logout Service (HTTP-Redirect binding)
  router.get("/slo", async (req: Request, res: Response, next: NextFunction) => {
    try {
      // The signature covers the raw query string
      const query = req.originalUrl.slice(req.originalUrl.indexOf("?") + 1);
      await handleSlo(req, res, {
        request: req.query.SAMLRequest ? query : undefined,
        response: req.query.SAMLResponse ? query : undefined,
        relayState: stringOrUndefined(req.query.RelayState),
      });
    } catch (err) {
      next(err);
    }
  });

  return router;
}

/**
 * Middleware to require SAML authentication
 *
 * @example
 * ```typescript
 * app.get('/protected', requireAuth(), (req, res) => {
 *   res.send(`Hello ${req.session.user.name}`);
 * });
 * ```
 */
export function requireAuth(options?: {
  /** Session property name (default: 'user') */
  sessionProperty?: string;
  /** Login URL (default: '/saml/login') */
  loginUrl?: string;
}): (req: Request, res: Response, next: NextFunction) => void {
  const sessionProperty = options?.sessionProperty || "user";
  const loginUrl = options?.loginUrl || "/saml/login";

  return (req: Request, res: Response, next: NextFunction): void => {
    const session = getSession(req);
    if (session && session[sessionProperty]) {
      next();
    } else {
      const returnTo = encodeURIComponent(req.originalUrl);
      res.redirect(`${loginUrl}?returnTo=${returnTo}`);
    }
  };
}
