import * as path from "path";
import { HttpMethod, NameIdFormat, SignatureMethod } from "../dist";

// eslint-disable-next-line @typescript-eslint/no-require-imports
const binding = require("node-gyp-build")(path.join(__dirname, ".."));

// The native binding takes its constants from Lasso headers
describe("Constants match Lasso", () => {
  test.each(Object.entries(binding.HttpMethod as Record<string, number>))(
    "HttpMethod.%s",
    (name, value) => {
      expect(HttpMethod[name as keyof typeof HttpMethod]).toBe(value);
    }
  );

  test.each(Object.entries(binding.SignatureMethod as Record<string, number>))(
    "SignatureMethod.%s",
    (name, value) => {
      expect(SignatureMethod[name as keyof typeof SignatureMethod]).toBe(value);
    }
  );

  test("NameIdFormat", () => {
    expect(NameIdFormat).toEqual(binding.NameIdFormat);
  });
});
