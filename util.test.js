import test from "node:test";
import assert from "node:assert";
import { route, clock, ease } from "./util.js";
test("route", () => { assert.equal(route(""), "home"); assert.equal(route("#/shield?x=1"), "shield"); });
test("clock", () => assert.equal(clock(3725), "01:02:05"));
test("ease is clamped", () => { assert.equal(ease(-1), 0); assert.equal(ease(2), 1); });
