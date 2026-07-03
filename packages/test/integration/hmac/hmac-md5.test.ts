import cryptojs from "crypto-js";
import { HmacMD5 } from "@kaffee/espresso";
import { TestConfig } from "../../helpers/config";
test("hmac md5 testing", () => {
  expect(HmacMD5(TestConfig.word, TestConfig.key).toString()).toBe(
    cryptojs.HmacMD5(TestConfig.word, TestConfig.key).toString()
  );
});
