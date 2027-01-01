import type { AddressInfo } from "net";
import type { Server as HttpServer } from "http";
import express from "express";
import session from "express-session";
import {
  AuthnContext,
  createSamlSp,
  HttpMethod,
  init,
  Login,
  Logout,
  NameIdFormat,
  requireAuth,
  type SamlSpConfig,
  type SamlUser,
  type Server,
  Session,
  SignatureMethod,
} from "../dist";
import { createFederation, fixture, IDP, queryOf, SP } from "./helpers";

// Redirect-only or POST-only IdP
const only = (xml: string, binding: string): string =>
  xml.replace(/<Single(SignOn|Logout)Service[^>]*\/>/g, (tag) =>
    tag.includes(binding) ? tag : ""
  );

/** Minimal browser: keeps cookies, doesn't follow redirections */
class Browser {
  private cookie = "";

  constructor(private readonly base: string) {}

  async request(path: string, body?: Record<string, string>) {
    const res = await fetch(this.base + path, {
      method: body ? "POST" : "GET",
      body: body && new URLSearchParams(body),
      headers: this.cookie ? { cookie: this.cookie } : {},
      redirect: "manual",
    });
    const cookie = res.headers.get("set-cookie");
    if (cookie) {
      this.cookie = cookie.split(";")[0];
    }
    return {
      status: res.status,
      location: res.headers.get("location") ?? "",
      body: await res.text(),
      cookie: this.cookie,
    };
  }
}

const input = (html: string, name: string): string =>
  html.match(new RegExp(`name="${name}" value="([^"]*)"`))?.[1] ?? "";

describe("Express middleware", () => {
  let httpServer: HttpServer | undefined;
  let idp: Server;
  let users: SamlUser[];
  let logouts: number;

  beforeAll(() => {
    init();
  });

  beforeEach(() => {
    idp = createFederation().idp;
    users = [];
    logouts = 0;
  });

  afterEach(() => {
    httpServer?.close();
    httpServer = undefined;
  });

  async function start(config: Partial<SamlSpConfig> = {}): Promise<Browser> {
    const app = express();
    app.use(session({ secret: "test", resave: false, saveUninitialized: false }));
    app.use(
      "/saml",
      createSamlSp({
        spMetadata: fixture("sp-metadata.xml"),
        spKey: fixture("sp-key.pem"),
        spCert: fixture("sp-cert.pem"),
        idpMetadata: fixture("idp-metadata.xml"),
        onAuth: (user) => {
          users.push(user);
          return { id: user.nameId };
        },
        onLogout: () => {
          logouts++;
        },
        ...config,
      })
    );
    app.get("/private", requireAuth(), (_req, res) => {
      res.send("private");
    });
    app.use(
      (
        err: Error,
        _req: express.Request,
        res: express.Response,
        _next: express.NextFunction
      ) => {
        res.status(500).send(err.message);
      }
    );
    const server = app.listen(0, "127.0.0.1");
    httpServer = server;
    await new Promise((resolve) => server.once("listening", resolve));
    return new Browser(
      `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    );
  }

  /** Answer to an AuthnRequest */
  function respond(request: string, nameId = "user@example.com") {
    // As a real IdP, which authenticates the user between both steps
    const received = new Login(idp);
    received.processAuthnRequestMsg(request);
    const login = new Login(idp, received.dump());
    login.validateRequestMsg();
    login.setNameId(nameId, NameIdFormat.EMAIL);
    login.setAttributes([
      { name: "mail", values: [nameId] },
      { name: "groups", values: ["admins", "<users> & co"] },
      { name: "__proto__", values: ["x"] },
    ]);
    login.buildAssertion();
    return {
      login,
      SAMLResponse: login.buildResponseMsg().responseBody as string,
    };
  }

  async function signIn(browser: Browser, returnTo = "/private") {
    const { location } = await browser.request(
      `/saml/login?returnTo=${encodeURIComponent(returnTo)}`
    );
    const { login, SAMLResponse } = respond(queryOf(location));
    const body = {
      SAMLResponse,
      RelayState: new URL(location).searchParams.get("RelayState") as string,
    };
    return { login, body, res: await browser.request("/saml/acs", body) };
  }

  test.each([
    [undefined, /rsa-sha256$/],
    [SignatureMethod.RSA_SHA1, /rsa-sha1$/],
  ])("signatureMethod: %s", async (signatureMethod, expected) => {
    const browser = await start({
      signatureMethod,
      spMetadata: fixture("sp-metadata.xml").replace(
        'AuthnRequestsSigned="false"',
        'AuthnRequestsSigned="true"'
      ),
    });
    const { location } = await browser.request("/saml/login");
    expect(new URL(location).searchParams.get("SigAlg")).toMatch(expected);
  });

  test("login", async () => {
    const browser = await start();
    const denied = await browser.request("/private");
    expect(denied.location).toBe("/saml/login?returnTo=%2Fprivate");

    const { location, cookie } = await browser.request(denied.location);
    expect(location).toMatch(/^https:\/\/idp\.example\.com\/saml\/sso\?/);
    const { SAMLResponse } = respond(queryOf(location));
    const RelayState = new URL(location).searchParams.get("RelayState") as string;
    // Limit of the SAML specification
    expect(RelayState.length).toBeLessThanOrEqual(80);

    const res = await browser.request("/saml/acs", { SAMLResponse, RelayState });
    expect(res.body).toBe("Found. Redirecting to /private");
    expect(res.location).toBe("/private");
    expect(res.cookie).not.toBe(cookie);
    expect((await browser.request("/private")).body).toBe("private");

    expect(users).toHaveLength(1);
    expect(users[0].nameId).toBe("user@example.com");
    expect(users[0].sessionIndex).toBeTruthy();
    expect(users[0].attributes.mail).toBe("user@example.com");
    expect(users[0].attributes.groups).toEqual(["admins", "<users> & co"]);
    expect(Object.getPrototypeOf(users[0].attributes)).toBe(Object.prototype);
  });

  test("options are sent in the AuthnRequest", async () => {
    const browser = await start({
      forceAuthn: true,
      isPassive: true,
      nameIdFormat: NameIdFormat.PERSISTENT,
      authnContext: AuthnContext.X509,
      idpMetadata: only(fixture("idp-metadata.xml"), "HTTP-POST"),
    });
    const { body } = await browser.request("/saml/login");
    const xml = Buffer.from(input(body, "SAMLRequest"), "base64").toString();
    expect(xml).toContain('ForceAuthn="true"');
    expect(xml).toContain('IsPassive="true"');
    expect(xml).toContain(`Format="${NameIdFormat.PERSISTENT}"`);
    expect(xml).toContain(`${AuthnContext.X509}</saml:AuthnContextClassRef>`);
  });

  test("login using HTTP-POST, if the IdP only supports it", async () => {
    const browser = await start({
      idpMetadata: only(fixture("idp-metadata.xml"), "HTTP-POST"),
    });
    const { body } = await browser.request("/saml/login?returnTo=/private");
    const { SAMLResponse } = respond(input(body, "SAMLRequest"));
    const res = await browser.request("/saml/acs", {
      SAMLResponse,
      RelayState: input(body, "RelayState"),
    });
    expect(res.location).toBe("/private");
  });

  test("a missing RelayState is accepted, a wrong one is not", async () => {
    const browser = await start();
    const { location } = await browser.request("/saml/login?returnTo=/private");
    const { SAMLResponse } = respond(queryOf(location));
    expect(
      (await browser.request("/saml/acs", { SAMLResponse, RelayState: "x" }))
        .status
    ).toBe(400);
    expect((await browser.request("/saml/acs", { SAMLResponse })).location).toBe(
      "/private"
    );
  });

  test("a response to another request is rejected", async () => {
    const browser = await start();
    const attacker = await browser.request("/saml/login");
    const { SAMLResponse } = respond(queryOf(attacker.location), "attacker");
    await browser.request("/saml/login");
    const res = await browser.request("/saml/acs", { SAMLResponse });
    expect(res.status).toBe(500);
    expect(users).toHaveLength(0);
    expect((await browser.request("/private")).status).toBe(302);
  });

  test("a response can't be replayed", async () => {
    const browser = await start();
    const { body, res } = await signIn(browser);
    expect(res.location).toBe("/private");
    expect((await browser.request("/saml/acs", body)).status).toBe(400);
  });

  test.each(["https://evil.com/", "//evil.com", "/\\evil.com", "/\t/evil.com"])(
    "no redirection to %j after login",
    async (url) => {
      const browser = await start();
      expect((await signIn(browser, url)).res.location).toBe("/");
    }
  );

  test.each([
    ["HTTP-Redirect", HttpMethod.REDIRECT],
    ["HTTP-POST", HttpMethod.POST],
  ])("logout started by the SP using %s", async (binding, method) => {
    const browser = await start({
      idpMetadata: only(fixture("idp-metadata.xml"), binding),
    });
    const { location, body } = await browser.request("/saml/login");
    const { login, SAMLResponse } = respond(
      location ? queryOf(location) : input(body, "SAMLRequest")
    );
    await browser.request("/saml/acs", { SAMLResponse });
    expect((await browser.request("/private")).status).toBe(200);

    const request = await browser.request("/saml/logout");
    expect(logouts).toBe(1);
    expect((await browser.request("/private")).status).toBe(302);

    const logout = new Logout(idp);
    logout.processRequestMsg(
      method === HttpMethod.POST
        ? input(request.body, "SAMLRequest")
        : queryOf(request.location)
    );
    logout.session = login.session;
    logout.validateRequest();
    const response = logout.buildResponseMsg();
    const res = response.responseBody
      ? await browser.request("/saml/slo", {
          SAMLResponse: response.responseBody,
        })
      : await browser.request(`/saml/slo?${queryOf(response.responseUrl)}`);
    expect(res.location).toBe("/");
    expect(logouts).toBe(1);
  });

  describe.each([
    ["HTTP-Redirect", HttpMethod.REDIRECT],
    ["HTTP-POST", HttpMethod.POST],
  ])("logout started by the IdP using %s", (_binding, method) => {
    async function idpLogout(browser: Browser, login: Login) {
      const logout = new Logout(idp);
      logout.session = Session.fromDump(login.session?.dump() as string);
      logout.initRequest(SP, method);
      logout.relayState = "state";
      const request = logout.buildRequestMsg();
      const res =
        method === HttpMethod.POST
          ? await browser.request("/saml/slo", {
              SAMLRequest: request.responseBody as string,
              RelayState: "state",
            })
          : await browser.request(`/saml/slo?${queryOf(request.responseUrl)}`);
      return {
        logout,
        response:
          method === HttpMethod.POST
            ? input(res.body, "SAMLResponse")
            : queryOf(res.location),
        relayState:
          method === HttpMethod.POST
            ? input(res.body, "RelayState")
            : new URL(res.location).searchParams.get("RelayState"),
      };
    }

    test("closes the session", async () => {
      const browser = await start();
      const { login } = await signIn(browser);
      const { logout, response, relayState } = await idpLogout(browser, login);
      logout.processResponseMsg(response);
      expect(relayState).toBe("state");
      expect(logouts).toBe(1);
      expect((await browser.request("/private")).status).toBe(302);
    });

    test("is refused for another user", async () => {
      const browser = await start();
      await signIn(browser);
      const other = new Login(idp);
      const sp = createFederation().sp;
      const spLogin = new Login(sp);
      spLogin.initAuthnRequest(IDP);
      other.processAuthnRequestMsg(
        queryOf(spLogin.buildAuthnRequestMsg().responseUrl)
      );
      other.validateRequestMsg();
      other.setNameId("other@example.com", NameIdFormat.EMAIL);
      other.buildAssertion();
      other.buildResponseMsg();

      const { logout, response } = await idpLogout(browser, other);
      expect(() => logout.processResponseMsg(response)).toThrow(/Lasso error/);
      expect(logouts).toBe(0);
      expect((await browser.request("/private")).status).toBe(200);
    });
  });

  test("the session is closed even if onLogout fails", async () => {
    const browser = await start({
      onLogout: () => {
        throw new Error("failure");
      },
    });
    await signIn(browser);
    expect((await browser.request("/saml/logout")).status).toBe(500);
    expect((await browser.request("/private")).status).toBe(302);
  });

  test.each([
    ["without", /<SingleLogoutService[^>]*\/>/g],
    ["with only a SOAP", /<SingleLogoutService[^>]*HTTP-[^>]*\/>/g],
  ])("logout %s SLO service at the IdP is only local", async (_name, removed) => {
    const browser = await start({
      idpMetadata: fixture("idp-metadata.xml").replace(removed, ""),
    });
    await signIn(browser);
    expect((await browser.request("/saml/logout")).location).toBe("/");
    expect((await browser.request("/private")).status).toBe(302);
  });

  test("unsigned logout messages are refused", async () => {
    const browser = await start();
    await signIn(browser);
    const xml = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0" IssueInstant="2027-01-01T00:00:00Z"><saml:Issuer>${IDP}</saml:Issuer><saml:NameID>user@example.com</saml:NameID></samlp:LogoutRequest>`;
    const SAMLRequest = Buffer.from(xml).toString("base64");
    expect((await browser.request("/saml/slo", { SAMLRequest })).status).toBe(500);
    expect((await browser.request("/private")).status).toBe(200);
  });
});
