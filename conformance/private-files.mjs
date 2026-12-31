import assert from "node:assert/strict";
import { get } from "node:http";

// Pass the path separately so the client sends the dot segment verbatim.
export async function checkPrivateFiles(origin, source) {
  for (const path of ["/.env", "/../.env", "/composer.json", "/package.json", source]) {
    const status = await new Promise((resolve, reject) => {
      get(origin, { path }, res => {
        res.resume();
        resolve(res.statusCode);
      }).on("error", reject);
    });
    assert.ok(status >= 300 && status < 500, path + " returned " + status);
  }
}
