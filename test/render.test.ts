import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { describe, it } from "node:test";
import { compileTags, ConfigError, loadConfig, matchTags, parseConfig } from "../src/model/config.ts";
import { DECODE_HASH_SOURCE, SCRIPT, STYLE } from "../src/render/assets.ts";
import { anchorId, isSecdefWarning, jsonForScript, renderHtml } from "../src/render/html.ts";
import type { FunctionInfo } from "../src/model/types.ts";
import { defaultGrants, doc, pgUrl, policy, table, trigger, TEAM_ROLE } from "./fixtures.ts";
import { loadRulesSchema, validate } from "../src/model/schema.ts";
import { assertRulesDocument, RulesDocumentError } from "../src/model/validate.ts";

const tags = compileTags(loadConfig());
const JWT = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.c2lnbmF0dXJlX3NpZ25hdHVyZQ";
const MFA = "((auth.jwt() ->> 'aal'::text) = 'aal2'::text)";

/** Cuts the element with the given id up to the next </section>. */
function section(html: string, id: string): string {
  const start = html.indexOf(`id="${id}"`);
  assert.ok(start >= 0, `section ${id} not found`);
  return html.slice(start, html.indexOf("</section>", start));
}

const evil = "x</script><img src=x onerror=alert(1)>";
const fixture = doc({
  tables: [
    table({
      name: "tags",
      policies: [
        policy({ name: "all access", command: "ALL", using: TEAM_ROLE }),
        policy({ name: "mfa", command: "ALL", permissive: false, using: MFA }),
        policy({ name: "broken", command: "SELECT", using: "((a = 1) AND (b = 2)" }),
        policy({ name: "own", command: "UPDATE", using: "((created_by = auth.uid()) AND (deleted IS FALSE))" })
      ],
      triggers: [
        trigger({
          name: "guard",
          events: ["INSERT", "UPDATE"],
          when: "(new.status <> old.status)",
          updateColumns: ["status"]
        })
      ]
    }),
    table({ name: "open_table", rls: { enabled: false, forced: false } }),
    table({ name: evil, policies: [policy({ name: evil, command: "SELECT", using: `name = '${evil}'` })] })
  ],
  views: [
    {
      name: "v_ok",
      kind: "view",
      securityInvoker: true,
      securityBarrier: false,
      definition: "SELECT 1",
      baseRelations: [],
      grants: []
    },
    {
      name: "v_definer",
      kind: "view",
      securityInvoker: false,
      securityBarrier: false,
      definition: "SELECT 1",
      baseRelations: [],
      grants: []
    }
  ],
  functions: [
    {
      name: "get_team_ids_for_roles",
      identityArguments: "roles team_role[]",
      returns: "SETOF uuid",
      kind: "function",
      language: "sql",
      volatility: "STABLE",
      securityDefiner: true,
      searchPath: null,
      executableBy: { anon: true, authenticated: true },
      definition: `CREATE FUNCTION ... AS $$ select net.http_post('${pgUrl({ user: "postgres", password: "pw", port: 54322 })}', '${JWT}') $$`
    }
  ]
});

describe("renderHtml", () => {
  const html = renderHtml(fixture, { tags });

  it("shows an ALL policy in all four operation cells, marked as from ALL", () => {
    for (const op of ["SELECT", "INSERT", "UPDATE", "DELETE"]) {
      const s = section(html, anchorId("c", "tags", op));
      assert.ok(s.includes("all access"), op);
      assert.ok(s.includes("from ALL"), op);
    }
  });

  it("lists what is not covered in the reference tab without claiming that Storage is out of scope", () => {
    const s = section(html, "tab-meta");
    assert.ok(s.includes("<h3>Not covered</h3>"));
    assert.ok(s.includes("The cron schema is not covered."));
    assert.ok(s.includes("Of the storage schema only storage.objects and the settings of storage.buckets are covered"));
    assert.ok(!/\bv1\b/.test(s));
  });

  it("composes RESTRICTIVE policies with AND", () => {
    const s = section(html, anchorId("c", "tags", "SELECT"));
    assert.ok(s.includes("RESTRICTIVE (all must pass = AND)"));
    assert.ok(s.includes("PERMISSIVE (any one passes = OR)"));
    assert.ok(s.includes("MFA (aal2)"));
  });

  it("labels roles without PERMISSIVE policies as denied by default and service_role as bypassing RLS", () => {
    const s = section(html, anchorId("c", "tags", "SELECT"));
    assert.ok(s.includes("denied by default")); // anon
    assert.ok(s.includes("bypasses RLS"));
  });

  it("separates UPDATE USING (target rows) from WITH CHECK (new rows) and flags the reuse of USING", () => {
    const s = section(html, anchorId("c", "tags", "UPDATE"));
    assert.ok(s.includes("USING (target rows)"));
    assert.ok(s.includes("WITH CHECK (new rows)"));
    assert.ok(s.includes("the USING expression is reused"));
    assert.ok(s.includes("own rows"));
    assert.ok(s.includes("excludes soft-deleted"));
  });

  it("orders evaluation as BEFORE, WITH CHECK, constraints, AFTER and shows trigger attributes", () => {
    const s = section(html, anchorId("c", "tags", "INSERT"));
    const order = ["BEFORE triggers", "WITH CHECK</b>", "Constraints</b>", "AFTER triggers"].map((k) => s.indexOf(k));
    assert.ok(
      order.every((i) => i >= 0),
      String(order)
    );
    assert.deepEqual(
      [...order].sort((a, b) => a - b),
      order
    );
    assert.ok(s.includes("guard"));
    assert.ok(s.includes("INSERT | UPDATE"));
    assert.ok(s.includes("UPDATE OF: status"));
    assert.ok(s.includes("WHEN:"));
    assert.ok(s.includes("FOR EACH ROW"));
  });

  it("shows expressions it cannot split as the original SQL", () => {
    const s = section(html, anchorId("c", "tags", "SELECT"));
    assert.ok(s.includes("could not split; original SQL"));
    assert.ok(s.includes('b = <span class="n">2</span>'));
  });

  it("warns about RLS-disabled tables, views without security_invoker and risky SECURITY DEFINER functions", () => {
    assert.ok(html.includes('class="row-danger"'));
    assert.ok(section(html, anchorId("c", "open_table", "SELECT")).includes("RLS is disabled"));
    assert.ok(html.includes("security_invoker not set"));
    assert.ok(html.includes("search_path not set"));
    assert.ok(html.includes("executable by anon"));
    assert.ok(html.includes("Tables with RLS disabled: 1"));
    assert.ok(html.includes("Views that may bypass RLS: 1"));
  });

  it("links helper functions called by policies to their definitions", () => {
    assert.ok(html.includes(`<a class="f" href="#${anchorId("fn", "get_team_ids_for_roles", "0")}">`));
    assert.ok(html.includes(`id="${anchorId("fn", "get_team_ids_for_roles", "0")}"`));
  });

  it("escapes names and definitions so that </script> cannot break out of the embedded JSON", () => {
    assert.ok(!html.includes("<img src=x"));
    const scripts = html.match(/<script[\s>]/g) ?? [];
    assert.equal(scripts.length, 2); // the embedded JSON and the viewer script only
    const json = html.slice(
      html.indexOf('id="rules-json">'),
      html.indexOf("</script>", html.indexOf('id="rules-json">'))
    );
    assert.ok(!json.includes("<"));
    assert.ok(json.includes("\\u003c/script\\u003e"));
  });

  it("never outputs connection strings or JWTs found in function bodies", () => {
    assert.ok(!html.includes("postgresql://"));
    assert.ok(!html.includes(JWT));
    assert.ok(!/eyJ[A-Za-z0-9_-]{8,}\./.test(html));
    assert.ok(html.includes("[REDACTED]"));
  });

  it("allows only the hashes of the inline STYLE / SCRIPT in the CSP", () => {
    const hash = (s: string) => createHash("sha256").update(s).digest("base64");
    assert.ok(html.includes(`script-src 'sha256-${hash(SCRIPT)}'`));
    assert.ok(html.includes(`style-src 'sha256-${hash(STYLE)}'`));
    assert.ok(html.includes("default-src 'none'"));
    // Drop quoted attribute values first: escaped text inside them may legitimately contain " onerror="
    const markup = html.replace(/"[^"]*"/g, '""');
    assert.ok(!/<[^>]*\son[a-z]+=/i.test(markup));
    assert.ok(!/<[^>]*\sstyle=/i.test(markup));
  });

  it("produces documents that conform to schemas/rules.schema.json", () => {
    assert.deepEqual(validate(loadRulesSchema(), fixture), []);
    assert.notDeepEqual(validate(loadRulesSchema(), { ...fixture, formatVersion: 2 }), []);
  });
});

describe("renderHtml without TRUNCATE", () => {
  const html = renderHtml(
    doc({
      tables: [
        table({
          name: "audit",
          triggers: [trigger({ name: "wipe_guard", events: ["TRUNCATE"], timing: "BEFORE", level: "STATEMENT" })],
          grants: defaultGrants().filter((g) => g.privilege !== "TRUNCATE")
        }),
        table({
          name: "restricted",
          grants: defaultGrants().filter((g) => !(g.grantee === "anon" && g.privilege === "DELETE"))
        })
      ]
    }),
    { tags }
  ).replace(/<script type="application\/json" id="rules-json">.*?<\/script>/s, ""); // rules.json keeps them

  it("has no TRUNCATE column, cell detail or note", () => {
    assert.ok(!html.includes("<th>TRUNCATE</th>"));
    assert.ok(!html.includes(`id="${anchorId("c", "audit", "TRUNCATE")}"`));
    assert.ok(!html.includes("not subject to RLS"));
  });

  it("does not show TRUNCATE-only triggers", () => {
    assert.ok(!html.includes("wipe_guard"));
  });

  /** Cuts the GRANTs <details> of a table. */
  const grantsOf = (name: string) => {
    const start = html.indexOf("<summary>GRANTs", html.indexOf(`id="${anchorId("t", name)}"`));
    return html.slice(start, html.indexOf("</details>", start));
  };

  it("treats a revoked TRUNCATE as the Supabase default", () => {
    assert.ok(!grantsOf("audit").includes("revoked from default"));
    assert.ok(grantsOf("audit").includes("Same as the Supabase default"));
  });

  it("notes that TRUNCATE is not compared, with or without a difference", () => {
    assert.ok(grantsOf("restricted").includes("revoked from default"));
    for (const name of ["audit", "restricted"]) assert.ok(grantsOf(name).includes("TRUNCATE is not compared"), name);
  });
});

describe("renderHtml with omitted policy expressions", () => {
  const html = renderHtml(
    doc({
      tables: [
        table({
          name: "omit",
          policies: [
            policy({ name: "sel_no_using", command: "SELECT" }),
            policy({ name: "ins_no_check", command: "INSERT" }),
            policy({ name: "restr_no_using", command: "DELETE", permissive: false }),
            policy({ name: "del", command: "DELETE", using: "(v > 0)" })
          ]
        })
      ]
    }),
    { tags }
  );

  it("labels an omitted expression by its effect instead of showing it as a condition", () => {
    const select = section(html, anchorId("c", "omit", "SELECT"));
    assert.ok(select.includes('USING omitted</span> <span class="muted">this policy grants no rows'));
    assert.ok(select.includes("The PERMISSIVE policies that apply omit the expression this operation needs"));
    assert.ok(!select.includes("(none)"));
    const insert = section(html, anchorId("c", "omit", "INSERT"));
    assert.ok(insert.includes('WITH CHECK omitted</span> <span class="muted">this policy allows no rows'));
    const del = section(html, anchorId("c", "omit", "DELETE"));
    assert.ok(del.includes("no restriction from this policy"));
    assert.ok(!/\btrue\b[^<]*omitted/.test(select + insert + del));
  });
});

describe("renderHtml with a crafted rules.json", () => {
  const META = "<meta http-equiv=refresh content=0;url=https://attacker.example>";
  // renderHtml is called directly (bypassing assertRulesDocument), so feed markup through enum-like and numeric fields
  const crafted = doc({
    tables: [
      table({
        name: "parent",
        columns: [{ name: "id", type: "int", notNull: true, default: null, identity: META as never, generated: false }],
        triggers: [trigger({ name: "t", timing: META as never, events: [META as never] })],
        constraints: [{ kind: META as never, name: "c", columns: [], definition: "x" }]
      }),
      table({
        name: "child",
        constraints: [
          {
            kind: "foreign",
            name: "child_parent",
            columns: ["parent_id"],
            references: { schema: "public", table: "parent", columns: ["id"] },
            onDelete: META as never,
            onUpdate: META as never,
            definition: "FOREIGN KEY (parent_id) REFERENCES parent(id)"
          }
        ]
      })
    ],
    functions: [
      {
        name: "f",
        identityArguments: "",
        returns: "void",
        kind: "function",
        language: "sql",
        volatility: META as never,
        securityDefiner: false,
        searchPath: null,
        executableBy: { anon: false, authenticated: true },
        definition: null
      }
    ],
    externalForeignKeys: [
      {
        kind: "foreign",
        name: "ext",
        columns: ["parent_id"],
        references: { schema: "public", table: "parent", columns: ["id"] },
        onDelete: META as never,
        onUpdate: META as never,
        definition: "x",
        from: { schema: "other", table: "t" }
      }
    ],
    excluded: { extensionOwnedFunctions: META as never, extensionOwnedRelations: META as never, eventTriggers: [] }
  });

  it("escapes every interpolated field so no injected tag reaches the output", () => {
    const html = renderHtml(crafted, { tags });
    assert.ok(!/<meta http-equiv=refresh/i.test(html));
    assert.equal((html.match(/<meta[\s>]/gi) ?? []).length, 4); // charset, viewport, CSP, referrer
    assert.ok(html.includes("&lt;meta http-equiv=refresh"));
    assert.ok(html.includes("Functions owned by extensions: ?"));
  });
});

describe("schema validation of crafted keys", () => {
  const withSourceKey = (key: string) => {
    // Built through JSON.parse so that "__proto__" becomes an own property, as it would in a crafted file
    const json = JSON.stringify(doc()).replace('"source":{', `"source":{${JSON.stringify(key)}:1,`);
    return JSON.parse(json) as unknown;
  };

  it("rejects Object.prototype member names as unknown properties", () => {
    for (const key of ["constructor", "toString", "hasOwnProperty", "valueOf", "__proto__"]) {
      const d = withSourceKey(key);
      assert.ok(Object.hasOwn((d as { source: object }).source, key), key);
      const errors = validate(loadRulesSchema(), d);
      assert.ok(
        errors.includes(`$.source: unexpected property ${JSON.stringify(key)}`),
        `${key}: ${errors.join("; ")}`
      );
      assert.throws(() => assertRulesDocument(d), RulesDocumentError, key);
    }
  });

  it("escapes control characters of unknown keys in the error message", () => {
    const d = withSourceKey("\u001b[31mred");
    const errors = validate(loadRulesSchema(), d).join("; ");
    assert.ok(!errors.includes("\u001b"));
    assert.ok(errors.includes("\\u001b[31mred"));
    assert.throws(
      () => assertRulesDocument(d),
      (e: unknown) => e instanceof RulesDocumentError && !e.message.includes("\u001b")
    );
  });
});

describe("tag configs", () => {
  it("rejects a non-string description as a ConfigError", () => {
    const tag = { id: "x", label: "x", pattern: "x" };
    assert.throws(() => parseConfig({ tags: [{ ...tag, description: 1 }] }), ConfigError);
    assert.throws(
      () => parseConfig({ tags: [{ ...tag, description: { text: "x" } }] }),
      /tags\[0\]\.description must be a string/
    );
    assert.equal(parseConfig({ tags: [{ ...tag, description: "ok" }] }).tags[0]?.description, "ok");
    assert.equal(parseConfig({ tags: [tag] }).tags[0]?.description, undefined);
  });

  it("loads the bundled default and a custom config file, which replaces the defaults", () => {
    const custom = compileTags(loadConfig(join(import.meta.dirname, "custom-tags.config.json")));
    assert.deepEqual(
      matchTags("(tenant_id IN ( SELECT current_tenant_ids() AS current_tenant_ids))", custom).map((t) => t.id),
      ["tenant"]
    );
    assert.equal(
      custom.find((t) => t.id === "tenant")?.description,
      "Limits rows to the tenants of the signed-in user"
    );
    assert.deepEqual(
      matchTags("(SELECT IS_ADMIN FROM members)", custom).map((t) => t.id),
      ["admin-flag"]
    );
    assert.deepEqual(
      matchTags("true", custom).map((t) => t.id),
      []
    );
    assert.deepEqual(
      matchTags("true", tags).map((t) => t.id),
      ["always"]
    );
  });
});

describe("jsonForScript", () => {
  it("escapes < > & and line separators and still round-trips through JSON.parse", () => {
    const value = { s: "</script><!-- & \u2028\u2029" };
    const out = jsonForScript(value);
    assert.ok(!/[<>&\u2028\u2029]/.test(out));
    assert.deepEqual(JSON.parse(out), value);
  });
});

describe("anchorId", () => {
  it("encodes non-alphanumeric characters without collisions", () => {
    assert.notEqual(anchorId("t", "a-b"), anchorId("t", "a.b"));
    assert.match(anchorId("c", 'x"<y', "SELECT"), /^[A-Za-z0-9_.-]+$/);
  });
});

describe("viewer script decodeHash", () => {
  const decodeHash = new Function(`${DECODE_HASH_SOURCE}; return decodeHash;`)() as (hash: string) => string;

  it("decodes a percent-encoded hash", () => {
    assert.equal(decodeHash("#c--a.20b"), "c--a.20b");
    assert.equal(decodeHash("#tab%2Dmatrix"), "tab-matrix");
    assert.equal(decodeHash(""), "");
  });

  it("falls back to the raw text instead of throwing on a malformed hash", () => {
    assert.equal(decodeHash("#%"), "%");
    assert.equal(decodeHash("#%E0%A4%A"), "%E0%A4%A");
  });

  it("is the decoder the viewer script actually uses", () => {
    assert.ok(SCRIPT.includes(DECODE_HASH_SOURCE));
    assert.ok(SCRIPT.includes("decodeHash(location.hash)"));
    assert.ok(!SCRIPT.includes("decodeURIComponent(location.hash"));
  });
});

/** A function for the trigger tests: by default a SECURITY DEFINER trigger function with a pinned search_path that anon can execute. */
function rpc(name: string, extra: Partial<FunctionInfo> = {}): FunctionInfo {
  return {
    name,
    identityArguments: "",
    returns: "trigger",
    kind: "function",
    language: "plpgsql",
    volatility: "VOLATILE",
    securityDefiner: true,
    searchPath: '""',
    executableBy: { anon: true, authenticated: true },
    comment: null,
    definition: null,
    ...extra
  };
}

describe("isSecdefWarning for trigger functions", () => {
  it("judges a SECURITY DEFINER trigger function by search_path alone, ignoring anon EXECUTE", () => {
    assert.equal(isSecdefWarning(rpc("t")), false);
    assert.equal(isSecdefWarning(rpc("t", { searchPath: null })), true);
    assert.equal(isSecdefWarning(rpc("t", { returns: "void" })), true);
    assert.equal(isSecdefWarning(rpc("t", { returns: "trigger_audit" })), true);
  });

  it("treats a function returning event_trigger as a trigger function", () => {
    assert.equal(isSecdefWarning(rpc("e", { returns: "event_trigger" })), false);
    assert.equal(isSecdefWarning(rpc("e", { returns: "event_trigger", searchPath: null })), true);
  });
});

/** Cuts the article of the i-th function, from its opening tag to its closing tag. */
function fnArticle(html: string, name: string, i: number): string {
  const at = html.indexOf(`id="${anchorId("fn", name, String(i))}"`);
  assert.ok(at >= 0, `function ${name} not found`);
  const start = html.lastIndexOf("<article", at);
  return html.slice(start, html.indexOf("</article>", start));
}

/** The opening tag of the i-th function's article. */
function fnClass(html: string, name: string, i: number): string {
  const article = fnArticle(html, name, i);
  return article.slice(0, article.indexOf(">") + 1);
}

const REVIEW_HEADING = "<h3>SECURITY DEFINER functions to review (";

/** Cuts the review table of the Functions tab, from its heading to the filter checkboxes. */
function reviewTable(html: string): string {
  const start = html.indexOf(REVIEW_HEADING);
  assert.ok(start >= 0, "review heading not found");
  return html.slice(start, html.indexOf('id="fn-secdef-only"', start));
}

/** The link targets in a region, in order; the review table has one link per row. */
function reviewLinks(region: string): string[] {
  return [...region.matchAll(/href="#([^"]+)"/g)].map((m) => m[1] ?? "");
}

/** Cuts the row of the review table that links to the given id. */
function reviewRow(region: string, id: string): string {
  const at = region.indexOf(`href="#${id}"`);
  assert.ok(at >= 0, `row ${id} not found`);
  return region.slice(at, region.indexOf("</tr>", at));
}

describe("renderHtml with trigger functions", () => {
  const html = renderHtml(
    doc({
      functions: [
        rpc("audit_trg"),
        rpc("unpinned_trg", { searchPath: null }),
        rpc("plain_trg", { securityDefiner: false }),
        rpc("ddl_guard", { returns: "event_trigger" }),
        rpc("rpc_fn", { returns: "void" })
      ]
    }),
    { tags }
  );
  const DANGER_ANON = '<span class="badge danger">executable by anon</span>';
  const TRIGGER_BADGE = '<span class="badge">trigger</span>';
  const TRIGGERS = [
    ["audit_trg", 0],
    ["unpinned_trg", 1],
    ["plain_trg", 2],
    ["ddl_guard", 3]
  ] as const;

  it("does not flag trigger functions as executable by anon", () => {
    for (const [name, i] of [
      ["audit_trg", 0],
      ["unpinned_trg", 1],
      ["ddl_guard", 3]
    ] as const)
      assert.ok(!fnArticle(html, name, i).includes(DANGER_ANON), name);
    for (const [name, i] of [
      ["audit_trg", 0],
      ["ddl_guard", 3]
    ] as const) {
      assert.ok(!fnClass(html, name, i).includes("fn-warn"), name);
      assert.ok(fnClass(html, name, i).includes("fn-secdef"), name);
    }
    assert.ok(fnClass(html, "unpinned_trg", 1).includes("fn-warn"));
    assert.ok(fnArticle(html, "unpinned_trg", 1).includes('<span class="badge danger">search_path not set</span>'));
    assert.ok(fnClass(html, "rpc_fn", 4).includes("fn-warn"));
    assert.ok(fnArticle(html, "rpc_fn", 4).includes(DANGER_ANON));
  });

  it("shows anon: can execute of a trigger function as a neutral badge", () => {
    for (const [name, i] of TRIGGERS)
      assert.ok(fnArticle(html, name, i).includes('<span class="badge">anon: can execute</span>'), name);
    assert.ok(fnArticle(html, "rpc_fn", 4).includes('<span class="badge warn">anon: can execute</span>'));
  });

  it("marks every trigger function, SECURITY INVOKER included, with a trigger badge", () => {
    for (const [name, i] of TRIGGERS.filter(([name]) => name !== "ddl_guard"))
      assert.ok(fnArticle(html, name, i).includes(TRIGGER_BADGE), name);
    assert.ok(!fnArticle(html, "rpc_fn", 4).includes(TRIGGER_BADGE));
  });

  it("labels a function returning event_trigger as event trigger", () => {
    assert.ok(fnArticle(html, "ddl_guard", 3).includes('<span class="badge">event trigger</span>'));
    assert.ok(!fnArticle(html, "ddl_guard", 3).includes(TRIGGER_BADGE));
  });

  it("leaves trigger functions out of the executable-by-anon count and the overview's review count", () => {
    assert.ok(section(html, "tab-functions").includes(", 1 executable by anon)"));
    assert.ok(html.includes("SECURITY DEFINER functions to review: 2"));
    assert.ok(html.includes("5 functions (4 SECURITY DEFINER)"));
  });

  it("states how many SECURITY DEFINER functions are trigger functions", () => {
    assert.ok(
      section(html, "tab-functions").includes(
        "4 SECURITY DEFINER functions (3 trigger functions; 1 without search_path, 1 executable by anon)"
      )
    );
  });

  it("lists a trigger function for review only when its search_path is not set, and never for anon EXECUTE", () => {
    const region = reviewTable(html);
    const unpinned = anchorId("fn", "unpinned_trg", "1");
    const rpcFn = anchorId("fn", "rpc_fn", "4");
    assert.deepEqual(reviewLinks(region), [unpinned, rpcFn]);
    assert.ok(region.startsWith(`${REVIEW_HEADING}2)</h3>`));
    assert.match(reviewRow(region, unpinned), /<span class="badge[^"]*">search_path not set<\/span>/);
    assert.match(reviewRow(region, rpcFn), /<span class="badge[^"]*">executable by anon<\/span>/);
    assert.ok(!reviewRow(region, unpinned).includes("executable by anon"));
    assert.ok(!reviewRow(region, rpcFn).includes("search_path not set"));
  });
});

describe("renderHtml without SECURITY DEFINER functions to review", () => {
  const html = renderHtml(
    doc({
      functions: [rpc("audit_trg"), rpc("invoker_fn", { securityDefiner: false, searchPath: null, returns: "void" })]
    }),
    { tags }
  );

  it("shows the review heading with (0) and a note before the filters, outside #fn-list", () => {
    const tab = section(html, "tab-functions");
    assert.ok(tab.includes("<h3>SECURITY DEFINER functions to review (0)</h3>"));
    assert.ok(tab.includes("No SECURITY DEFINER functions need review."));
    const summary = tab.indexOf("SECURITY DEFINER functions run with");
    const heading = tab.indexOf(REVIEW_HEADING);
    const filters = tab.indexOf('id="fn-secdef-only"');
    const list = tab.indexOf('<div id="fn-list">');
    assert.ok(summary >= 0 && summary < heading && heading < filters && filters < list);
  });
});

describe("renderHtml with the SECURITY DEFINER review table", () => {
  const pinned = { returns: "void", executableBy: { anon: false, authenticated: true } };
  const unpinned = { ...pinned, searchPath: null };
  const html = renderHtml(
    doc({
      functions: [
        rpc("quiet", pinned),
        rpc("dup", pinned),
        rpc("dup", { ...unpinned, identityArguments: "a integer" }),
        rpc(evil, { ...unpinned, identityArguments: '"p<b>" text' }),
        rpc("unpinned_trg", { searchPath: null }),
        rpc("ddl_unpinned", { returns: "event_trigger", searchPath: null }),
        rpc("invoker", { securityDefiner: false, searchPath: null, returns: "void" })
      ]
    }),
    { tags }
  );

  it("lists a function to review as name(arguments), escaped", () => {
    const region = reviewTable(html);
    assert.ok(region.includes("x&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;(&quot;p&lt;b&gt;&quot; text)"));
    assert.ok(region.includes("dup(a integer)"));
    assert.ok(!region.includes("<img"));
    assert.ok(!region.includes("<b>"));
    assert.ok(!region.includes('class="fn'));
  });

  it("links each row to the article of that very function by its index in doc.functions, overloads included", () => {
    const region = reviewTable(html);
    const links = reviewLinks(region);
    assert.deepEqual(links, [
      anchorId("fn", "dup", "2"),
      anchorId("fn", evil, "3"),
      anchorId("fn", "unpinned_trg", "4"),
      anchorId("fn", "ddl_unpinned", "5")
    ]);
    assert.match(region, new RegExp(`href="#${anchorId("fn", "dup", "2")}"[^>]*>dup\\(a integer\\)</a>`));
    const overview = /SECURITY DEFINER functions to review: (\d+)/.exec(html);
    assert.ok(overview);
    assert.equal(links.length, Number(overview[1]));
    assert.equal(links.length, html.split('class="fn fn-warn').length - 1);
    assert.ok(region.startsWith(`${REVIEW_HEADING}4)</h3>`));
  });

  it("marks trigger and event trigger functions in the table with the same badges as their articles", () => {
    const region = reviewTable(html);
    const trg = reviewRow(region, anchorId("fn", "unpinned_trg", "4"));
    const ddl = reviewRow(region, anchorId("fn", "ddl_unpinned", "5"));
    const dup = reviewRow(region, anchorId("fn", "dup", "2"));
    assert.ok(trg.includes('<span class="badge">trigger</span>'));
    assert.ok(ddl.includes('<span class="badge">event trigger</span>'));
    assert.ok(!ddl.includes('<span class="badge">trigger</span>'));
    assert.ok(!dup.includes('<span class="badge">trigger</span>'));
    assert.ok(!dup.includes('<span class="badge">event trigger</span>'));
  });
});
