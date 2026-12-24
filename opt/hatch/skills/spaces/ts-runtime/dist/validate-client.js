// @bun
// src/validate-client-cli.ts
import { readdir, readFile, stat } from "fs/promises";
import { dirname, join as join2, relative } from "path";

// src/validate-client.ts
var REASON_QUERY_CLIENT_IMPORT = 'value-importing `QueryClient` from "@tanstack/react-query" is not allowed in web artifact client code. ' + 'Use the SDK\'s shared instance: `import { spaceQueryClient } from "@hatch/space-sdk/client"`. ' + "QueryClient defaults (cache lifetime, retry policy, refetch behavior) are tuned in the SDK so they stay consistent across every web artifact.";
var REASON_QUERY_CLIENT_STAR_IMPORT = 'star-importing "@tanstack/react-query" is not allowed because it exposes `QueryClient` via the namespace. ' + "Import the named hooks/components you actually need (e.g. `useQuery`, `useMutation`, `QueryClientProvider`).";
var REASON_QUERY_CLIENT_NEW = "constructing a new `QueryClient(...)` in web artifact client code is not allowed. " + 'Use the SDK\'s shared instance: `import { spaceQueryClient } from "@hatch/space-sdk/client"`.';
var REASON_FROM_CHAR_CODE_SPREAD = "spreading a byte array into `String.fromCharCode(...)` is not allowed in web artifact client code: " + "it throws `RangeError: Maximum call stack size exceeded` on multi-megabyte inputs (any phone photo). " + "Encode binary data with the SDK instead: " + '`import { fileToBase64, bytesToBase64 } from "@hatch/space-sdk/client"`.';
function checkClientSource(content) {
  const commentsStripped = stripComments(content);
  const importViolation = findForbiddenQueryClientImport(commentsStripped);
  if (importViolation !== null)
    return importViolation;
  const fullyStripped = stripCommentsAndStrings(content);
  const newViolation = findForbiddenQueryClientConstruction(fullyStripped);
  if (newViolation !== null)
    return newViolation;
  const spreadViolation = findForbiddenFromCharCodeSpread(fullyStripped);
  if (spreadViolation !== null)
    return spreadViolation;
  return null;
}
function stripComments(source) {
  const out = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const c = source[i];
    const next = source[i + 1];
    if (c === "/" && next === "/") {
      out.push("  ");
      i += 2;
      while (i < n && source[i] !== `
`) {
        out.push(" ");
        i++;
      }
      continue;
    }
    if (c === "/" && next === "*") {
      out.push("  ");
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) {
        out.push(source[i] === `
` ? `
` : " ");
        i++;
      }
      if (i < n) {
        out.push("  ");
        i += 2;
      }
      continue;
    }
    out.push(c);
    i++;
  }
  return out.join("");
}
function stripCommentsAndStrings(source) {
  const out = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const c = source[i];
    const next = source[i + 1];
    if (c === "/" && next === "/") {
      out.push("  ");
      i += 2;
      while (i < n && source[i] !== `
`) {
        out.push(" ");
        i++;
      }
      continue;
    }
    if (c === "/" && next === "*") {
      out.push("  ");
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) {
        out.push(source[i] === `
` ? `
` : " ");
        i++;
      }
      if (i < n) {
        out.push("  ");
        i += 2;
      }
      continue;
    }
    if (c === "'" || c === '"') {
      const quote = c;
      out.push(" ");
      i++;
      while (i < n && source[i] !== quote) {
        if (source[i] === "\\" && i + 1 < n) {
          out.push("  ");
          i += 2;
          continue;
        }
        out.push(source[i] === `
` ? `
` : " ");
        i++;
      }
      if (i < n) {
        out.push(" ");
        i++;
      }
      continue;
    }
    if (c === "`") {
      out.push(" ");
      i++;
      let depth = 0;
      while (i < n) {
        const ch = source[i];
        if (depth === 0 && ch === "`")
          break;
        if (ch === "\\" && i + 1 < n) {
          out.push("  ");
          i += 2;
          continue;
        }
        if (ch === "$" && source[i + 1] === "{") {
          depth++;
          out.push("${");
          i += 2;
          continue;
        }
        if (depth > 0 && ch === "}") {
          depth--;
          out.push("}");
          i++;
          continue;
        }
        if (depth > 0) {
          out.push(ch);
          i++;
          continue;
        }
        out.push(ch === `
` ? `
` : " ");
        i++;
      }
      if (i < n) {
        out.push(" ");
        i++;
      }
      continue;
    }
    out.push(c);
    i++;
  }
  return out.join("");
}
function findForbiddenQueryClientImport(stripped) {
  const importStatement = /\bimport\s+(?:(type)\s+)?(?:\*\s+as\s+\w+|\{([^}]*)\}|\w+(?:\s*,\s*\{([^}]*)\})?)\s+from\s+["']@tanstack\/react-query["']/g;
  let match;
  while ((match = importStatement.exec(stripped)) !== null) {
    const fullMatch = match[0];
    const isTypeOnly = match[1] !== undefined;
    if (isTypeOnly)
      continue;
    if (/\*\s+as\s+\w+/.test(fullMatch)) {
      return REASON_QUERY_CLIENT_STAR_IMPORT;
    }
    const namedGroup = match[2] ?? match[3];
    if (namedGroup === undefined)
      continue;
    if (importsValueQueryClient(namedGroup)) {
      return REASON_QUERY_CLIENT_IMPORT;
    }
  }
  return null;
}
function importsValueQueryClient(namedImportList) {
  for (const raw of namedImportList.split(",")) {
    const entry = raw.trim();
    if (entry.length === 0)
      continue;
    if (/^type\s+/.test(entry))
      continue;
    const baseName = entry.split(/\s+as\s+/)[0].trim();
    if (baseName === "QueryClient")
      return true;
  }
  return false;
}
function findForbiddenQueryClientConstruction(stripped) {
  if (/\bnew\s+QueryClient\s*\(/.test(stripped)) {
    return REASON_QUERY_CLIENT_NEW;
  }
  return null;
}
function findForbiddenFromCharCodeSpread(stripped) {
  if (/\bString\s*\.\s*fromCharCode\s*\(\s*\.\.\./.test(stripped)) {
    return REASON_FROM_CHAR_CODE_SPREAD;
  }
  return null;
}

// src/validate-input-limits.ts
import { createRequire } from "module";
import { join } from "path";

// ../sdk/src/client/field-props.ts
var WRAPPERS = new Set(["optional", "nullable", "default", "prefault", "readonly", "catch"]);
var INTEGER_FORMATS = new Set(["safeint", "int32", "uint32", "int64", "uint64"]);
function describeRequest(schema) {
  const node = schema;
  if (node?._zod?.def.type !== "object") {
    return {};
  }
  return describe(node, "", new Set);
}
function describe(start, name, active, parentOptional = false) {
  let node = start;
  let optional = parentOptional;
  while (WRAPPERS.has(node._zod.def.type) && node._zod.def.innerType !== undefined) {
    if (node._zod.def.type !== "readonly" && node._zod.def.type !== "catch") {
      optional = true;
    }
    node = node._zod.def.innerType;
  }
  const def = node._zod.def;
  if (def.type === "object" && def.shape !== undefined) {
    if (active.has(node))
      return {};
    active.add(node);
    const fields = {};
    for (const [field, child] of Object.entries(def.shape)) {
      fields[field] = describe(child, field, active, optional);
    }
    active.delete(node);
    return fields;
  }
  if (def.type === "array" && def.element !== undefined) {
    return describe(def.element, name, active, true);
  }
  return scalar(node, name, optional);
}
function scalar(node, name, optional) {
  const props = { name };
  const bag = node._zod.bag;
  if (node._zod.def.type === "string") {
    if (bag.minimum !== undefined && bag.minimum > 0) {
      props.minLength = bag.minimum;
      if (!optional)
        props.required = true;
    }
    if (bag.maximum !== undefined)
      props.maxLength = bag.maximum;
    if (bag.format === "email" || bag.format === "url") {
      props.type = bag.format;
      if (!optional)
        props.required = true;
    }
    return props;
  }
  if (node._zod.def.type === "number") {
    const integer = bag.format !== undefined && INTEGER_FORMATS.has(bag.format);
    const step = integer ? 1 : 0;
    props.type = "number";
    props.step = integer ? 1 : "any";
    if (!optional)
      props.required = true;
    const min = tightest(Math.max, bag.minimum, bag.exclusiveMinimum, step);
    const max = tightest(Math.min, bag.maximum, bag.exclusiveMaximum, -step);
    if (min !== undefined)
      props.min = min;
    if (max !== undefined)
      props.max = max;
  }
  return props;
}
function tightest(pick, inclusive, exclusive, integerStep) {
  const bounds = [inclusive, exclusive === undefined ? undefined : exclusive + integerStep].filter((bound) => bound !== undefined && Number.isFinite(bound) && Math.abs(bound) < Number.MAX_SAFE_INTEGER);
  return bounds.length === 0 ? undefined : bounds.reduce(pick);
}

// ../sdk/src/input-limits-version.ts
var SCHEMA_INPUT_LIMITS_VERSION = 29;

// src/validate-input-limits.ts
var MAX_REPORTED = 5;
var LIMIT_ATTRIBUTES = ["maxLength", "minLength", "min", "max"];
var NON_TEXT_TYPES = new Set(["range", "date", "time", "datetime-local", "month", "week", "color", "checkbox", "radio", "file", "hidden"]);
function limitedRequestFields(actions) {
  const byName = new Map;
  const visit = (node, path) => {
    if (typeof node.name === "string") {
      const props = node;
      const limits = LIMIT_ATTRIBUTES.filter((attribute) => props[attribute] !== undefined).map((attribute) => `${attribute} ${props[attribute]}`).join(", ");
      if (limits.length > 0) {
        const leaf = path[path.length - 1];
        const list = byName.get(leaf) ?? [];
        list.push({ path: path.join("."), limits, numeric: props.min !== undefined || props.max !== undefined });
        byName.set(leaf, list);
      }
      return;
    }
    for (const [field, child] of Object.entries(node)) {
      visit(child, [...path, field]);
    }
  };
  for (const [action, definition] of Object.entries(actions)) {
    visit(describeRequest(definition.request), [action]);
  }
  return byName;
}
function loadActions(spaceDir) {
  try {
    const loaded = createRequire(join(spaceDir, "package.json"))(join(spaceDir, "server", "src", "actions.ts"));
    return loaded.Actions ?? null;
  } catch {
    return null;
  }
}
function loadTypeScript(spaceDir) {
  try {
    return createRequire(join(spaceDir, "package.json"))("typescript");
  } catch {
    return null;
  }
}
var PLAIN = /^\d+$/;
var UNIT_PRESERVING_FUNCTIONS = new Set(["Number", "String", "parseInt", "parseFloat"]);
var UNIT_PRESERVING_METHODS = new Set(["trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toString"]);
function valueFlow(ts, files, fieldsByAction) {
  const host = {
    getSourceFile: (name) => files.find((file) => file.fileName === name),
    writeFile: () => {},
    getDefaultLibFileName: () => "lib.d.ts",
    useCaseSensitiveFileNames: () => true,
    getCanonicalFileName: (name) => name,
    getCurrentDirectory: () => "/",
    getNewLine: () => `
`,
    fileExists: (name) => files.some((file) => file.fileName === name),
    readFile: () => {
      return;
    }
  };
  const options = { noLib: true, noResolve: true, jsx: ts.JsxEmit.Preserve, types: [] };
  const checker = ts.createProgram(files.map((file) => file.fileName), options, host).getTypeChecker();
  const symbols = [];
  const ids = new Map;
  const symbolOf = (name) => ts.isShorthandPropertyAssignment(name.parent) && name.parent.name === name ? checker.getShorthandAssignmentValueSymbol(name.parent) : checker.getSymbolAtLocation(name);
  const key = (symbol, prop) => {
    let id = ids.get(symbol);
    if (id === undefined)
      ids.set(symbol, id = symbols.push(symbol) - 1);
    return prop === undefined ? `${id}` : `${id}.${prop}`;
  };
  const allLeaves = new Set([...fieldsByAction.values()].flatMap((leaves) => [...leaves]));
  const leaves = (action) => action === "*" ? allLeaves : fieldsByAction.get(action) ?? new Set;
  const skip = (node) => ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node) ? skip(node.expression) : node;
  const calleeName = (node) => ts.isIdentifier(node) ? node.text : ts.isPropertyAccessExpression(node) ? node.name.text : undefined;
  const functionInit = (node) => {
    const init = skip(node);
    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
      return init;
    if (ts.isCallExpression(init) && calleeName(init.expression) === "useCallback" && init.arguments[0] !== undefined)
      return functionInit(init.arguments[0]);
    return;
  };
  const isParameter = (symbol) => {
    let node = symbol?.valueDeclaration ?? symbol?.declarations?.[0];
    while (node !== undefined && (ts.isBindingElement(node) || ts.isObjectBindingPattern(node) || ts.isArrayBindingPattern(node)))
      node = node.parent;
    return node !== undefined && ts.isParameter(node);
  };
  const functions = new Map;
  const mutationFns = new Map;
  const setterOf = new Map;
  const setterCalls = new Map;
  const formData = new Set;
  const callSites = new Map;
  const inputs = [];
  const inputByNode = new Map;
  const walk = (node, visit) => {
    visit(node);
    ts.forEachChild(node, (child) => walk(child, visit));
  };
  for (const file of files) {
    walk(file, (node) => {
      if (ts.isFunctionDeclaration(node) && node.name !== undefined) {
        const symbol = symbolOf(node.name);
        if (symbol !== undefined)
          functions.set(symbol, node);
      } else if (ts.isVariableDeclaration(node) && node.initializer !== undefined) {
        const init = skip(node.initializer);
        if (ts.isIdentifier(node.name)) {
          const symbol = symbolOf(node.name);
          if (symbol === undefined)
            return;
          const fn = functionInit(init);
          if (fn !== undefined)
            functions.set(symbol, fn);
          if (ts.isCallExpression(init) && calleeName(init.expression) === "useMutation" && init.arguments[0] !== undefined && ts.isObjectLiteralExpression(init.arguments[0])) {
            const option = init.arguments[0].properties.find((p) => ts.isPropertyAssignment(p) && p.name.getText() === "mutationFn");
            const mutationFn = option !== undefined && ts.isPropertyAssignment(option) ? functionInit(option.initializer) : undefined;
            if (mutationFn !== undefined)
              mutationFns.set(symbol, mutationFn);
          }
          if (ts.isNewExpression(init) && calleeName(init.expression) === "FormData")
            formData.add(symbol);
        } else if (ts.isArrayBindingPattern(node.name) && ts.isCallExpression(init) && calleeName(init.expression) === "useState") {
          const [state, setter] = node.name.elements;
          const stateSymbol = state !== undefined && ts.isBindingElement(state) ? symbolOf(state.name) : undefined;
          const setterSymbol = setter !== undefined && ts.isBindingElement(setter) ? symbolOf(setter.name) : undefined;
          if (stateSymbol !== undefined && setterSymbol !== undefined)
            setterOf.set(setterSymbol, stateSymbol);
        }
      } else if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
        if (/^(?:input|textarea)$/.test(node.tagName.getText())) {
          const input = { node, file, token: `input:${inputs.length}` };
          inputs.push(input);
          inputByNode.set(node, input);
        }
      }
    });
  }
  const trace = (node) => {
    const expr = skip(node);
    if (ts.isIdentifier(expr)) {
      const symbol = symbolOf(expr);
      return symbol === undefined ? [] : [key(symbol)];
    }
    if (ts.isPropertyAccessExpression(expr)) {
      const name = expr.name.text;
      const inner = skip(expr.expression);
      if (name === "value" && ts.isPropertyAccessExpression(inner) && /^(?:target|currentTarget)$/.test(inner.name.text) && ts.isIdentifier(skip(inner.expression))) {
        const symbol = symbolOf(skip(inner.expression));
        return symbol === undefined ? [] : [key(symbol, "#value")];
      }
      if (name === "length")
        return null;
      let root = expr;
      while (ts.isPropertyAccessExpression(root) && !ts.isIdentifier(skip(root.expression)))
        root = skip(root.expression);
      if (!ts.isPropertyAccessExpression(root))
        return null;
      const symbol = symbolOf(skip(root.expression));
      return symbol === undefined ? [] : [key(symbol, root.name.text)];
    }
    if (ts.isElementAccessExpression(expr))
      return trace(expr.expression);
    if (ts.isCallExpression(expr)) {
      const callee = skip(expr.expression);
      if (ts.isIdentifier(callee) && UNIT_PRESERVING_FUNCTIONS.has(callee.text))
        return expr.arguments[0] === undefined ? [] : trace(expr.arguments[0]);
      if (ts.isPropertyAccessExpression(callee) && UNIT_PRESERVING_METHODS.has(callee.name.text))
        return trace(callee.expression);
      const arg = expr.arguments[0];
      if (ts.isPropertyAccessExpression(callee) && callee.name.text === "get" && ts.isIdentifier(skip(callee.expression)) && arg !== undefined && ts.isStringLiteralLike(arg)) {
        const symbol = symbolOf(skip(callee.expression));
        if (symbol !== undefined && formData.has(symbol))
          return [`form:${arg.text}`];
      }
      return null;
    }
    if (ts.isBinaryExpression(expr)) {
      const op = expr.operatorToken.kind;
      if (op !== ts.SyntaxKind.QuestionQuestionToken && op !== ts.SyntaxKind.BarBarToken && op !== ts.SyntaxKind.AmpersandAmpersandToken)
        return null;
      const [left, right] = [trace(expr.left), trace(expr.right)];
      if (op !== ts.SyntaxKind.AmpersandAmpersandToken && left !== null)
        return [...left, ...right ?? []];
      return left === null || right === null ? null : [...left, ...right];
    }
    if (ts.isConditionalExpression(expr)) {
      const [yes, no] = [trace(expr.whenTrue), trace(expr.whenFalse)];
      return yes === null || no === null ? null : [...yes, ...no];
    }
    if (ts.isPrefixUnaryExpression(expr))
      return expr.operator === ts.SyntaxKind.PlusToken ? trace(expr.operand) : null;
    if (ts.isLiteralExpression(expr) || expr.kind === ts.SyntaxKind.TrueKeyword || expr.kind === ts.SyntaxKind.FalseKeyword || expr.kind === ts.SyntaxKind.NullKeyword)
      return [];
    return null;
  };
  const withProp = (keys, prop) => keys.filter((k) => PLAIN.test(k)).map((k) => `${k}.${prop}`);
  const propOf = (node, prop) => {
    const expr = skip(node);
    if (ts.isArrowFunction(expr) && !ts.isBlock(expr.body))
      return propOf(expr.body, prop);
    if (!ts.isObjectLiteralExpression(expr))
      return withProp(trace(expr) ?? [], prop);
    const named = expr.properties.find((p) => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && p.name.getText() === prop);
    if (named !== undefined && ts.isPropertyAssignment(named))
      return trace(named.initializer) ?? [];
    if (named !== undefined && ts.isShorthandPropertyAssignment(named)) {
      const symbol = symbolOf(named.name);
      return symbol === undefined ? [] : [key(symbol)];
    }
    return expr.properties.flatMap((p) => ts.isSpreadAssignment(p) ? withProp(trace(p.expression) ?? [], prop) : []);
  };
  const valueOf = (node, prop) => {
    const expr = skip(node);
    if (prop !== undefined)
      return propOf(expr, prop);
    return ts.isArrowFunction(expr) && !ts.isBlock(expr.body) ? trace(expr.body) ?? [] : trace(expr) ?? [];
  };
  const pendingSends = [];
  const send = (action, payload) => {
    if (payload !== undefined)
      for (const [field, keys] of entries(payload, leaves(action)))
        for (const k of keys)
          pendingSends.push([[k], `${action}.${field}`]);
  };
  const entries = (node, names) => {
    const expr = skip(node);
    const built = ts.isIdentifier(expr) ? symbolOf(expr)?.valueDeclaration : undefined;
    if (built !== undefined && ts.isVariableDeclaration(built) && built.initializer !== undefined && ts.isObjectLiteralExpression(skip(built.initializer))) {
      return entries(built.initializer, names);
    }
    if (!ts.isObjectLiteralExpression(expr)) {
      const keys = trace(expr) ?? [];
      return [...names].map((name) => [name, withProp(keys, name)]);
    }
    const out = [];
    const explicit = new Set(expr.properties.filter((p) => !ts.isSpreadAssignment(p)).map((p) => p.name?.getText()));
    for (const p of expr.properties) {
      if (ts.isPropertyAssignment(p)) {
        const value = skip(p.initializer);
        const mapped = listItem(value);
        if (ts.isObjectLiteralExpression(value))
          out.push(...entries(value, names));
        else if (ts.isArrayLiteralExpression(value))
          for (const el of value.elements)
            out.push(...ts.isObjectLiteralExpression(el) ? entries(el, names) : []);
        else if (mapped !== undefined)
          out.push(...entries(mapped, names));
        else {
          const keys = trace(value);
          if (keys !== null)
            out.push([p.name.getText(), keys]);
        }
      } else if (ts.isShorthandPropertyAssignment(p)) {
        const symbol = symbolOf(p.name);
        out.push([p.name.text, symbol === undefined ? [] : [key(symbol)]]);
      } else if (ts.isSpreadAssignment(p)) {
        const keys = trace(p.expression) ?? [];
        for (const name of names)
          if (!explicit.has(name))
            out.push([name, withProp(keys, name)]);
      }
    }
    return out;
  };
  const listItem = (value) => {
    if (!ts.isCallExpression(value) || calleeName(value.expression) !== "map" || value.arguments[0] === undefined)
      return;
    const fn = functionInit(value.arguments[0]);
    const body = fn !== undefined && (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) ? fn.body : undefined;
    const returned = body === undefined ? undefined : ts.isBlock(body) ? body.statements.find(ts.isReturnStatement)?.expression : body;
    return returned !== undefined && ts.isObjectLiteralExpression(skip(returned)) ? skip(returned) : undefined;
  };
  const addCall = (fn, args) => {
    if (fn === undefined)
      return;
    const list = callSites.get(fn) ?? [];
    list.push(args);
    callSites.set(fn, list);
  };
  for (const file of files) {
    walk(file, (node) => {
      if (ts.isCallExpression(node)) {
        const callee = skip(node.expression);
        const arg = node.arguments[0];
        if (ts.isIdentifier(callee)) {
          const symbol = symbolOf(callee);
          if (symbol === undefined)
            return;
          if (functions.has(symbol))
            addCall(functions.get(symbol), [...node.arguments]);
          else if (setterOf.has(symbol)) {
            const state = setterOf.get(symbol);
            if (arg !== undefined)
              setterCalls.set(state, [...setterCalls.get(state) ?? [], arg]);
          } else if (/^on[A-Z]/.test(callee.text) && isParameter(symbol))
            send("*", arg);
        } else if (ts.isPropertyAccessExpression(callee)) {
          const name = callee.name.text;
          const base = skip(callee.expression);
          const baseSymbol = ts.isIdentifier(base) ? symbolOf(base) : undefined;
          if (/^mutate(?:Async)?$/.test(name) && baseSymbol !== undefined && mutationFns.has(baseSymbol))
            addCall(mutationFns.get(baseSymbol), [...node.arguments]);
          else if (fieldsByAction.has(name))
            send(name, arg);
          else if (/^on[A-Z]/.test(name) && isParameter(baseSymbol))
            send("*", arg);
        }
      } else if (ts.isJsxAttribute(node) && /^on[A-Z]/.test(node.name.getText())) {
        const input = inputByNode.get(node.parent.parent);
        const expr = node.initializer !== undefined && ts.isJsxExpression(node.initializer) ? node.initializer.expression : undefined;
        if (input === undefined || expr === undefined)
          return;
        const handler = skip(expr);
        if (ts.isIdentifier(handler)) {
          const symbol = symbolOf(handler);
          addCall(symbol === undefined ? undefined : functions.get(symbol), [{ input: input.token }]);
        } else if (ts.isArrowFunction(handler) || ts.isFunctionExpression(handler))
          addCall(handler, [{ input: input.token }]);
      }
    });
  }
  const memo = new Map;
  const origins = (k) => {
    const known = memo.get(k);
    if (known !== undefined)
      return known;
    const found = new Set([k]);
    memo.set(k, found);
    const [id, prop] = k.includes(".") ? [k.slice(0, k.indexOf(".")), k.slice(k.indexOf(".") + 1)] : [k, undefined];
    const symbol = PLAIN.test(id) ? symbols[Number(id)] : undefined;
    const decl = symbol?.valueDeclaration ?? symbol?.declarations?.[0];
    if (symbol === undefined || decl === undefined)
      return found;
    const expand = (keys) => keys.forEach((from) => origins(from).forEach((o) => found.add(o)));
    if (ts.isVariableDeclaration(decl) && ts.isIdentifier(decl.name) && decl.initializer !== undefined && !functions.has(symbol)) {
      expand(valueOf(decl.initializer, prop));
    } else if (ts.isBindingElement(decl) && ts.isArrayBindingPattern(decl.parent)) {
      for (const value of setterCalls.get(symbol) ?? [])
        expand(valueOf(value, prop));
    } else if (ts.isParameter(decl) && ts.isIdentifier(decl.name)) {
      const index = decl.parent.parameters.indexOf(decl);
      for (const args of callSites.get(decl.parent) ?? []) {
        const arg = args[index];
        if (arg === undefined)
          continue;
        if ("input" in arg) {
          if (prop === "#value")
            found.add(arg.input);
        } else
          expand(valueOf(arg, prop));
      }
    } else if (ts.isBindingElement(decl) && ts.isObjectBindingPattern(decl.parent) && prop === undefined) {
      const name = (decl.propertyName ?? decl.name).getText();
      const owner = decl.parent.parent;
      if (ts.isVariableDeclaration(owner) && owner.initializer !== undefined)
        expand(propOf(owner.initializer, name));
      else if (ts.isParameter(owner)) {
        const index = owner.parent.parameters.indexOf(owner);
        for (const args of callSites.get(owner.parent) ?? []) {
          const arg = args[index];
          if (arg !== undefined && !("input" in arg))
            expand(propOf(arg, name));
        }
      }
    }
    return found;
  };
  const sends = pendingSends.map(([keys, path]) => ({ origins: origins(keys[0]), path }));
  const fedPaths = (input, value, name) => {
    const bound = new Set([input.token, ...value === undefined ? [] : trace(value) ?? []]);
    if (name !== undefined)
      bound.add(`form:${name}`);
    return new Set(sends.filter((s) => [...bound].some((b) => s.origins.has(b))).map((s) => s.path));
  };
  return { inputs, fedPaths };
}
function checkInputLimits(ts, sources, limited) {
  const fieldsByAction = new Map;
  for (const field of [...limited.values()].flat()) {
    const parts = field.path.split(".");
    fieldsByAction.set(parts[0], (fieldsByAction.get(parts[0]) ?? new Set).add(parts[parts.length - 1]));
  }
  if (fieldsByAction.size === 0)
    return [];
  const files = sources.map(({ rel, content }) => ts.createSourceFile(`/client/src/${rel}`, content, ts.ScriptTarget.Latest, true, rel.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS));
  const { inputs, fedPaths } = valueFlow(ts, files, fieldsByAction);
  const leaf = (path) => path.slice(path.lastIndexOf(".") + 1);
  const violations = [];
  for (const input of inputs) {
    let type;
    let numeric = false;
    let value;
    let name;
    let spreadPath;
    let spread = false;
    const handWritten = [];
    for (const attr of input.node.attributes.properties) {
      if (ts.isJsxSpreadAttribute(attr)) {
        const text = attr.expression.getText();
        if (/^FIELDS\b/.test(text)) {
          spread = true;
          spreadPath = /^FIELDS\.([\w$.]+)$/.exec(text)?.[1];
        }
        continue;
      }
      const attrName = attr.name.getText();
      const init = attr.initializer;
      const expr = init !== undefined && ts.isJsxExpression(init) ? init.expression : undefined;
      const text = init !== undefined && ts.isStringLiteral(init) ? init.text : expr !== undefined && ts.isStringLiteralLike(expr) ? expr.text : undefined;
      if (LIMIT_ATTRIBUTES.includes(attrName))
        handWritten.push(attrName);
      if (attrName === "type")
        type = text;
      if ((attrName === "type" || attrName === "inputMode") && text !== undefined)
        numeric ||= ["number", "numeric", "decimal"].includes(text);
      if (attrName === "name")
        name = text;
      if ((attrName === "value" || attrName === "defaultValue") && expr !== undefined)
        value = expr;
    }
    if (type !== undefined && NON_TEXT_TYPES.has(type))
      continue;
    const paths = fedPaths(input, value, name);
    const fed = [...limited.values()].flat().filter((field) => {
      const action = field.path.slice(0, field.path.indexOf("."));
      return paths.has(`${action}.${leaf(field.path)}`) || paths.has(`*.${leaf(field.path)}`);
    });
    const line = input.file.getLineAndCharacterOfPosition(input.node.getStart()).line + 1;
    const where = `${input.file.fileName.slice("/client/src/".length)}:${line}: <${input.node.tagName.getText()}>`;
    const listed = handWritten.map((a) => `\`${a}\``).join(", ");
    if (handWritten.length > 0 && spread) {
      violations.push(`${where} hand-writes ${listed} next to its FIELDS spread, overriding the request schema's limits. Remove the hand-written attributes.`);
    } else if (spread && spreadPath !== undefined && fed.length > 0 && !fed.some((field) => leaf(field.path) === leaf(spreadPath))) {
      const fix = fed.map((field) => `\`{...FIELDS.${field.path}}\``).join(" or ");
      violations.push(`${where} spreads \`FIELDS.${spreadPath}\`, but its value is sent as ${fed.map((field) => `\`${field.path}\``).join(" or ")}. Spread ${fix}.`);
    } else if (fed.length > 0 && !spread) {
      const fix = fed.map((field) => `\`{...FIELDS.${field.path}}\` (${field.limits})`).join(" or ");
      violations.push(handWritten.length > 0 ? `${where} hand-writes ${listed}. Limits come only from the request schema: remove them and spread ${fix}.` : `${where} edits a request field the schema limits but has no FIELDS spread. Spread ${fix}.`);
    }
    if (violations.length >= MAX_REPORTED)
      break;
  }
  return violations;
}
var REASON_CALL = /\b(?:set\w*(?:err|msg|message|status|notice|hint|warn|problem|feedback)\w*|on\w*(?:error|invalid)\w*|toast|alert|setCustomValidity|reportValidity)\s*\(([^)]*)\)/gi;
function showsReason(text) {
  return /\breportValidity\s*\(/.test(text) || [...text.matchAll(REASON_CALL)].some((call) => !/^\s*(?:""|''|``|null|undefined|false)?\s*$/.test(call[1]));
}
function checkBlankInputDrops(ts, sources, actions) {
  const skip = (node) => ts.isParenthesizedExpression(node) ? skip(node.expression) : node;
  const trimmed = (node) => {
    let expr = skip(node);
    if (ts.isPropertyAccessExpression(expr) && expr.name.text === "length")
      expr = skip(expr.expression);
    return ts.isCallExpression(expr) && ts.isPropertyAccessExpression(expr.expression) && expr.expression.name.text === "trim" ? expr.expression.expression : undefined;
  };
  const blankTest = (node) => {
    const expr = skip(node);
    if (ts.isPrefixUnaryExpression(expr) && expr.operator === ts.SyntaxKind.ExclamationToken) {
      const inner = blankTest(expr.operand);
      return inner && { subject: inner.subject, blankWhenTrue: !inner.blankWhenTrue };
    }
    const subject = trimmed(expr);
    if (subject !== undefined)
      return { subject, blankWhenTrue: false };
    if (!ts.isBinaryExpression(expr))
      return;
    const op = expr.operatorToken.kind;
    const K = ts.SyntaxKind;
    if (op === K.BarBarToken || op === K.AmpersandAmpersandToken) {
      const [left, right] = [blankTest(expr.left), blankTest(expr.right)];
      const want = op === K.BarBarToken;
      if (left?.blankWhenTrue === want)
        return left;
      if (right?.blankWhenTrue === want)
        return right;
      return;
    }
    const left = trimmed(expr.left);
    if (left === undefined)
      return;
    const value = skip(expr.right);
    const empty = ts.isStringLiteral(value) && value.text === "" || ts.isNumericLiteral(value) && value.text === "0";
    const one = ts.isNumericLiteral(value) && value.text === "1";
    if ((op === K.EqualsEqualsEqualsToken || op === K.EqualsEqualsToken) && empty)
      return { subject: left, blankWhenTrue: true };
    if ((op === K.ExclamationEqualsEqualsToken || op === K.ExclamationEqualsToken) && empty)
      return { subject: left, blankWhenTrue: false };
    if (op === K.LessThanToken && one || op === K.LessThanEqualsToken && empty)
      return { subject: left, blankWhenTrue: true };
    if (op === K.GreaterThanToken && empty || op === K.GreaterThanEqualsToken && one)
      return { subject: left, blankWhenTrue: false };
    return;
  };
  const saves = (node) => {
    let found = false;
    const visit = (child) => {
      if (found)
        return;
      if (ts.isCallExpression(child) && ts.isPropertyAccessExpression(child.expression)) {
        const name = child.expression.name.text;
        if (name === "mutate" || name === "mutateAsync" || actions.has(name))
          found = true;
      }
      ts.forEachChild(child, visit);
    };
    if (node !== undefined)
      visit(node);
    return found;
  };
  const exits = (node) => ts.isReturnStatement(node) || ts.isBlock(node) && node.statements.length > 0 && ts.isReturnStatement(node.statements[node.statements.length - 1]);
  const savesAfter = (node) => {
    const parent = node.parent;
    if (!ts.isBlock(parent) && !ts.isSourceFile(parent))
      return false;
    const statements = [...parent.statements];
    return statements.slice(statements.indexOf(node) + 1).some((statement) => saves(statement));
  };
  const violations = [];
  for (const { rel, content } of sources) {
    const file = ts.createSourceFile(`/client/src/${rel}`, content, ts.ScriptTarget.Latest, true, rel.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
    const disabledWhenBlank = [];
    const found = [];
    const visit = (node) => {
      if (ts.isJsxAttribute(node) && node.name.getText() === "disabled" && node.initializer !== undefined && ts.isJsxExpression(node.initializer)) {
        disabledWhenBlank.push(node.initializer.expression?.getText() ?? "");
      } else if (ts.isIfStatement(node)) {
        const test = blankTest(node.expression);
        if (test !== undefined) {
          const blankBranch = test.blankWhenTrue ? node.thenStatement : node.elseStatement;
          const silent = test.blankWhenTrue ? exits(node.thenStatement) && savesAfter(node) : saves(node.thenStatement);
          if (silent && !(blankBranch !== undefined && showsReason(blankBranch.getText())))
            found.push([node, test.subject]);
        }
      } else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken && !ts.isJsxExpression(node.parent)) {
        const test = blankTest(node.left);
        if (test !== undefined && !test.blankWhenTrue && saves(node.right))
          found.push([node, test.subject]);
      }
      ts.forEachChild(node, visit);
    };
    visit(file);
    for (const [node, subject] of found) {
      const name = subject.getText().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      if (disabledWhenBlank.some((guard) => new RegExp(`(?<![\\w$.])${name}(?![\\w$])`).test(guard)))
        continue;
      const line = file.getLineAndCharacterOfPosition(node.getStart()).line + 1;
      const shown = ts.isIfStatement(node) ? `if (${node.expression.getText()})` : node.getText().split(`
`)[0].slice(0, 80);
      violations.push(`${rel}:${line}: \`${shown}\` skips the save on blank text without telling the person. Show the reason next to the field instead: \`if (!title.trim()) { setTitleError(<correction>); return; }\` before the save.`);
      if (violations.length >= MAX_REPORTED)
        return violations;
    }
  }
  return violations;
}
var INPUT_LIMITS_GUIDANCE = "Give every form input the server's own limits: `const FIELDS = actionFields<typeof Actions>();` with " + '`import { actionFields } from "@hatch/space-sdk/fields" with { type: "macro" }`, then spread the request field it feeds ' + "onto the input. Put any limit an input needs into the action's request schema.";

// src/validate-client-cli.ts
function arg(name) {
  const flag = `--${name}=`;
  for (const raw of process.argv.slice(2)) {
    if (raw.startsWith(flag)) {
      return raw.slice(flag.length);
    }
  }
  return;
}
var clientDir = arg("client-dir");
if (!clientDir) {
  process.stderr.write(`usage: validate-client.js --client-dir=<path>
`);
  process.exit(2);
}
async function isNotFound(err) {
  return typeof err === "object" && err !== null && "code" in err && err.code === "ENOENT";
}
async function* walkTsSources(dir) {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch (err) {
    if (await isNotFound(err))
      return;
    throw err;
  }
  for (const entry of entries) {
    if (entry.name === "node_modules" || entry.name === "dist")
      continue;
    const full = join2(dir, entry.name);
    if (entry.isDirectory()) {
      yield* walkTsSources(full);
    } else if (entry.isFile() && (entry.name.endsWith(".ts") || entry.name.endsWith(".tsx"))) {
      yield full;
    }
  }
}
async function inputLimitViolations(sources) {
  const spaceDir = dirname(dirname(clientDir));
  const space = await readFile(join2(spaceDir, "space.json"), "utf8").then((text) => JSON.parse(text)).catch(() => null);
  if (typeof space?.platformVersion !== "number" || space.platformVersion < SCHEMA_INPUT_LIMITS_VERSION) {
    return [];
  }
  const actions = loadActions(spaceDir);
  const ts = loadTypeScript(spaceDir);
  const limited = actions === null ? new Map : limitedRequestFields(actions);
  if (ts === null)
    return [];
  const actionNames = new Set(actions === null ? [] : Object.keys(actions));
  return [...checkInputLimits(ts, sources, limited), ...checkBlankInputDrops(ts, sources, actionNames)].slice(0, 5);
}
function collectClientCodeMetrics(sources) {
  let fileCount = 0;
  let totalLoc = 0;
  let maxFileLoc = 0;
  let arbitraryTwCount = 0;
  let hexLiteralCount = 0;
  let webStorageWrites = 0;
  let tokenUtilityCount = 0;
  let testFileCount = 0;
  for (const { rel, content } of sources) {
    if (rel.endsWith(".d.ts"))
      continue;
    if (/\.(test|spec)\.tsx?$/.test(rel)) {
      testFileCount++;
      continue;
    }
    fileCount++;
    const loc = content.split(`
`).length;
    totalLoc += loc;
    if (loc > maxFileLoc)
      maxFileLoc = loc;
    arbitraryTwCount += (content.match(/\b(?:bg|text|border|ring|fill|stroke|from|to|via|w|h|p|px|py|m|mx|my|gap)-\[[^\]]+\]/g) ?? []).length;
    hexLiteralCount += (content.match(/#[0-9a-fA-F]{3,8}\b/g) ?? []).length;
    webStorageWrites += (content.match(/\b(?:localStorage|sessionStorage)\.(?:setItem|removeItem|clear)\s*\(/g) ?? []).length;
    tokenUtilityCount += (content.match(/\b(?:bg|text|border)-(?:background|foreground|surface|card|card-foreground|primary|primary-foreground|secondary|secondary-foreground|muted|muted-foreground|accent|accent-foreground|success|warning|destructive|border)\b/g) ?? []).length;
  }
  const maxFileSharePct = totalLoc > 0 ? Math.round(100 * maxFileLoc / totalLoc) : 0;
  return {
    fileCount,
    totalLoc,
    maxFileLoc,
    maxFileSharePct,
    arbitraryTwCount,
    hexLiteralCount,
    webStorageWrites,
    tokenUtilityCount,
    testFileCount
  };
}
async function main() {
  try {
    const dirStat = await stat(clientDir).catch(() => null);
    if (!dirStat || !dirStat.isDirectory()) {
      process.stdout.write(JSON.stringify({ ok: true, files: 0 }) + `
`);
      return 0;
    }
    let scanned = 0;
    const sources = [];
    for await (const filePath of walkTsSources(clientDir)) {
      const content = await readFile(filePath, "utf8");
      const rel = relative(clientDir, filePath);
      const reason = checkClientSource(content);
      if (reason !== null) {
        process.stderr.write(`${rel}: ${reason}
`);
        return 1;
      }
      sources.push({ rel, content });
      scanned++;
    }
    const limitViolations = await inputLimitViolations(sources);
    if (limitViolations.length > 0) {
      process.stderr.write(`${limitViolations.join(`
`)}
${INPUT_LIMITS_GUIDANCE}
`);
      return 1;
    }
    const metrics = collectClientCodeMetrics(sources);
    process.stdout.write(JSON.stringify({ ok: true, files: scanned, metrics }) + `
`);
    return 0;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`validate-client fatal: ${message}
`);
    return 2;
  }
}
main().then((code) => process.exit(code), (err) => {
  process.stderr.write(`validate-client fatal: ${String(err)}
`);
  process.exit(2);
});
