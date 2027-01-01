import * as fs from "fs";
import * as path from "path";
import { init, Identity, Login, Logout, Server, Session } from "../dist";

const fixture = (name: string): string =>
  fs.readFileSync(path.join(__dirname, "fixtures", name), "utf-8");

// Errors raised by the native code must reach JavaScript as exceptions: they
// used to abort the whole process.
describe("Native errors", () => {
  let server: Server;

  beforeAll(() => {
    init();
    server = Server.fromBuffers(
      fixture("idp-metadata.xml"),
      fixture("idp-key.pem"),
      fixture("idp-cert.pem")
    );
  });

  test("invalid messages throw a Lasso error", () => {
    expect(() => new Login(server).processAuthnRequestMsg("garbage")).toThrow(
      /Lasso error/
    );
    expect(() => new Login(server).processResponseMsg("garbage")).toThrow(
      /Lasso error/
    );
    expect(() => new Logout(server).processRequestMsg("garbage")).toThrow(
      /Lasso error/
    );
    expect(() => new Logout(server).processResponseMsg("garbage")).toThrow(
      /Lasso error/
    );
  });

  test("calls made in the wrong order throw a Lasso error", () => {
    expect(() => new Login(server).buildAuthnRequestMsg()).toThrow(
      /Lasso error/
    );
    expect(() => new Logout(server).buildRequestMsg()).toThrow(/Lasso error/);
  });

  test("invalid metadata and dumps throw", () => {
    expect(() =>
      server.addProviderFromBuffer("https://sp.example.com", "garbage")
    ).toThrow(/Lasso error/);
    expect(() => Server.fromBuffers("garbage", "garbage", "garbage")).toThrow();
    expect(() => Server.fromDump("garbage")).toThrow();
    expect(() => Identity.fromDump("garbage")).toThrow();
    expect(() => Session.fromDump("garbage")).toThrow();
  });

  test("wrong argument types throw a TypeError", () => {
    const login = new Login(server);
    expect(() =>
      login.processAuthnRequestMsg(undefined as unknown as string)
    ).toThrow(TypeError);
    expect(() => new Login(undefined as unknown as Server)).toThrow();
  });
});
