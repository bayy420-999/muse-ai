#!/usr/bin/env bun
// @bun

// src/validate-server-actions-cli.ts
import { dirname as dirname3, join as join4, relative as relative3, resolve as resolve3 } from "path";
import { stat } from "fs/promises";

// src/privileged-actions.ts
import { existsSync, readFileSync, statSync } from "fs";
import { dirname, extname, join, relative, resolve } from "path";

// ../sdk/src/server-contract.ts
var LEGACY_ACTION_BRAND = Symbol.for("@hatch/space-sdk/action");
var ACTION_DESCRIPTION_MAX_CHARS = 300;
function actionDescription(definition) {
  const description = definition.description?.replace(/[\s\u0000-\u001f\u007f]+/g, " ").trim();
  return description ? [...description].slice(0, ACTION_DESCRIPTION_MAX_CHARS).join("") : undefined;
}

// src/privileged-actions.ts
var PRIVILEGED_CONTRACT_MODULE = join(".generated", "privileged.contract.ts");
var MAX_RESOLVE_DEPTH = 16;
function analyzePrivilegedActions(ts, serverDir) {
  const root = resolve(serverDir);
  const sources = new Sources(ts, root);
  const hasContracts = existsSync(join(root, PRIVILEGED_CONTRACT_MODULE));
  const entry = sources.file(join(root, "src", "actions.ts"));
  const exported = entry === null ? null : sources.exported(entry, "Actions", 0) ?? sources.exported(entry, "default", 0);
  const entries = exported === null ? null : sources.entries(exported.node, exported.file, 0);
  if (entries === null) {
    if (hasContracts) {
      throw new Error("couldn't trace every entry of the Space's Actions map");
    }
    return [];
  }
  const actions = [];
  for (const { name, value, file } of entries) {
    const definition = value === null ? null : sources.definition(value, file);
    if (definition === null) {
      if (hasContracts) {
        actions.push({ name, check: "none", admits: [] });
      }
      continue;
    }
    if (!sources.declaresPrivileged(definition.spec, definition.file)) {
      continue;
    }
    const description = sources.description(definition.spec, definition.file);
    const handler = sources.handler(definition.spec, definition.file);
    const reach = handler === null ? { guarded: false, admits: new Set } : sources.reach(handler, 0);
    actions.push({
      name,
      ...description !== undefined ? { description } : {},
      check: reach.guarded ? "owner" : "none",
      admits: reach.guarded ? [...reach.admits].sort() : []
    });
  }
  return actions;
}

class Sources {
  ts;
  root;
  files = new Map;
  reaches = new Map;
  constructor(ts, root) {
    this.ts = ts;
    this.root = root;
  }
  file(path) {
    const canonical = resolve(path);
    if (this.files.has(canonical)) {
      return this.files.get(canonical);
    }
    let parsed = null;
    if (isWithin(this.root, canonical) && isFile(canonical)) {
      const kind = canonical.endsWith(".tsx") ? this.ts.ScriptKind.TSX : this.ts.ScriptKind.TS;
      parsed = this.ts.createSourceFile(canonical, readFileSync(canonical, "utf8"), this.ts.ScriptTarget.Latest, true, kind);
    }
    this.files.set(canonical, parsed);
    return parsed;
  }
  exported(file, name, depth) {
    const ts = this.ts;
    if (depth > MAX_RESOLVE_DEPTH) {
      return null;
    }
    for (const statement of file.statements) {
      if (name === "default" && ts.isExportAssignment(statement) && !statement.isExportEquals) {
        return { node: statement.expression, file };
      }
      if (!isExported(ts, statement)) {
        if (ts.isExportDeclaration(statement) && statement.exportClause && ts.isNamedExports(statement.exportClause)) {
          for (const element of statement.exportClause.elements) {
            if (element.name.text !== name) {
              continue;
            }
            const local = (element.propertyName ?? element.name).text;
            if (statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)) {
              const target = this.module(file, statement.moduleSpecifier.text);
              return target === null ? null : this.exported(target, local, depth + 1);
            }
            return this.local(file, local, depth + 1);
          }
        }
        continue;
      }
      const declared = this.declaredIn(statement, name, file);
      if (declared !== null) {
        return declared;
      }
    }
    return null;
  }
  local(file, name, depth) {
    const ts = this.ts;
    if (depth > MAX_RESOLVE_DEPTH) {
      return null;
    }
    for (const statement of file.statements) {
      const declared = this.declaredIn(statement, name, file);
      if (declared !== null) {
        return declared;
      }
      if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) {
        continue;
      }
      const clause = statement.importClause;
      if (clause === undefined || clause.isTypeOnly) {
        continue;
      }
      let imported = null;
      if (clause.name?.text === name) {
        imported = "default";
      }
      if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
        for (const element of clause.namedBindings.elements) {
          if (element.name.text === name && !element.isTypeOnly) {
            imported = (element.propertyName ?? element.name).text;
          }
        }
      }
      if (imported === null) {
        continue;
      }
      const target = this.module(file, statement.moduleSpecifier.text);
      return target === null ? null : this.exported(target, imported, depth + 1);
    }
    return null;
  }
  entries(node, file, depth) {
    const ts = this.ts;
    const value = this.resolveValue(node, file, depth);
    if (value === null || !ts.isObjectLiteralExpression(value.node)) {
      return null;
    }
    const entries = [];
    for (const property of value.node.properties) {
      if (ts.isSpreadAssignment(property)) {
        const spread = this.entries(property.expression, value.file, depth + 1);
        if (spread === null) {
          return null;
        }
        entries.push(...spread);
        continue;
      }
      if (ts.isShorthandPropertyAssignment(property)) {
        entries.push({ name: property.name.text, value: property.name, file: value.file });
        continue;
      }
      if (!ts.isPropertyAssignment(property)) {
        return null;
      }
      const name = propertyName(ts, property.name);
      if (name === null) {
        return null;
      }
      entries.push({ name, value: property.initializer, file: value.file });
    }
    return entries;
  }
  definition(node, file) {
    const ts = this.ts;
    const value = this.resolveValue(node, file, 0);
    if (value === null || !ts.isCallExpression(value.node)) {
      return null;
    }
    for (const argument of value.node.arguments) {
      const spec = this.resolveValue(argument, value.file, 1);
      if (spec !== null && ts.isObjectLiteralExpression(spec.node) && this.names(spec.node, "handler")) {
        return { spec: spec.node, file: spec.file };
      }
    }
    return null;
  }
  declaresPrivileged(spec, file) {
    const member = this.member(spec, "privileged");
    if (member === null) {
      return false;
    }
    const value = this.resolveValue(member, file, 0);
    if (value !== null && this.ts.isArrayLiteralExpression(value.node)) {
      return value.node.elements.length > 0;
    }
    return true;
  }
  description(spec, file) {
    const member = this.member(spec, "description");
    if (member === null) {
      return;
    }
    const value = this.resolveValue(member, file, 0);
    if (value === null || !this.ts.isStringLiteralLike(value.node)) {
      return;
    }
    return actionDescription({ description: value.node.text });
  }
  handler(spec, file) {
    const ts = this.ts;
    for (const property of spec.properties) {
      if (ts.isMethodDeclaration(property) && propertyName(ts, property.name) === "handler") {
        return { node: property, file };
      }
    }
    const member = this.member(spec, "handler");
    if (member === null) {
      return null;
    }
    const value = this.resolveValue(member, file, 0);
    if (value === null || !isFunctionLike(ts, value.node) || value.node.body === undefined) {
      return null;
    }
    return { node: value.node, file: value.file };
  }
  reach(fn, ctxIndex) {
    const key = `${fn.file.fileName}:${fn.node.pos}:${ctxIndex}`;
    const known = this.reaches.get(key);
    if (known === "pending") {
      return { guarded: false, admits: new Set };
    }
    if (known !== undefined) {
      return known;
    }
    this.reaches.set(key, "pending");
    const walk = new HandlerWalk(this.ts, this, fn, ctxIndex);
    const reach = walk.run();
    this.reaches.set(key, reach);
    return reach;
  }
  resolveFunction(node, file) {
    const value = this.resolveValue(node, file, 0);
    if (value === null || !isFunctionLike(this.ts, value.node) || value.node.body === undefined) {
      return null;
    }
    return { node: value.node, file: value.file };
  }
  stringList(node, file) {
    const ts = this.ts;
    const value = this.resolveValue(node, file, 0);
    if (value === null) {
      return null;
    }
    let list = value.node;
    if (ts.isNewExpression(list) && ts.isIdentifier(list.expression) && list.expression.text === "Set" && list.arguments?.length === 1) {
      const inner = this.resolveValue(list.arguments[0], value.file, 1);
      if (inner === null) {
        return null;
      }
      list = inner.node;
    }
    if (!ts.isArrayLiteralExpression(list)) {
      return null;
    }
    const strings = new Set;
    for (const element of list.elements) {
      if (!ts.isStringLiteralLike(element)) {
        return null;
      }
      strings.add(element.text);
    }
    return strings;
  }
  names(spec, name) {
    return spec.properties.some((property) => property.name !== undefined && propertyName(this.ts, property.name) === name);
  }
  member(spec, name) {
    const ts = this.ts;
    for (const property of spec.properties) {
      if (ts.isPropertyAssignment(property) && propertyName(ts, property.name) === name) {
        return property.initializer;
      }
      if (ts.isShorthandPropertyAssignment(property) && property.name.text === name) {
        return property.name;
      }
    }
    return null;
  }
  resolveValue(node, file, depth) {
    const ts = this.ts;
    const value = unwrap(ts, node);
    if (!ts.isIdentifier(value)) {
      return { node: value, file };
    }
    if (depth > MAX_RESOLVE_DEPTH) {
      return null;
    }
    const declared = this.local(file, value.text, depth + 1);
    if (declared === null) {
      return null;
    }
    if (isFunctionLike(ts, declared.node)) {
      return declared;
    }
    return this.resolveValue(declared.node, declared.file, depth + 1);
  }
  declaredIn(statement, name, file) {
    const ts = this.ts;
    if (ts.isFunctionDeclaration(statement) && statement.name?.text === name && statement.body) {
      return { node: statement, file };
    }
    if (ts.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name) && declaration.name.text === name && declaration.initializer) {
          return { node: declaration.initializer, file };
        }
      }
    }
    return null;
  }
  module(importer, specifier) {
    const base = specifier === "@space/privileged" ? join(this.root, ".generated", "privileged.contract") : specifier.startsWith("./") || specifier.startsWith("../") ? resolve(dirname(importer.fileName), specifier) : null;
    if (base === null) {
      return null;
    }
    const candidates = extname(base) === ".ts" || extname(base) === ".tsx" ? [base] : [`${base}.ts`, `${base}.tsx`, join(base, "index.ts"), base.replace(/\.js$/, ".ts")];
    for (const candidate of candidates) {
      const parsed = this.file(candidate);
      if (parsed !== null) {
        return parsed;
      }
    }
    return null;
  }
}

class HandlerWalk {
  ts;
  sources;
  fn;
  ctxNames = new Set;
  viewerNames = new Set;
  personNames = new Set;
  museNames = new Set;
  privilegedNames = new Set;
  ownerFlags = new Map;
  guarded = true;
  admits = new Set;
  constructor(ts, sources, fn, ctxIndex) {
    this.ts = ts;
    this.sources = sources;
    this.fn = fn;
    const parameter = fn.node.parameters[ctxIndex];
    if (parameter === undefined) {
      return;
    }
    if (ts.isIdentifier(parameter.name)) {
      this.ctxNames.add(parameter.name.text);
      return;
    }
    if (ts.isObjectBindingPattern(parameter.name)) {
      this.bindCtxPattern(parameter.name);
      return;
    }
    this.guarded = false;
  }
  run() {
    const body = this.fn.node.body;
    if (body !== undefined) {
      this.visit(body, null);
    }
    return { guarded: this.guarded, admits: this.admits };
  }
  visit(node, region) {
    const ts = this.ts;
    if (ts.isTypeNode(node) || ts.isTypeAliasDeclaration(node) || ts.isInterfaceDeclaration(node)) {
      return;
    }
    if (ts.isBlock(node) || ts.isCaseClause(node) || ts.isDefaultClause(node)) {
      this.statements(node.statements, region);
      return;
    }
    if (ts.isIfStatement(node)) {
      this.visit(node.expression, region);
      const owner = this.ownerTest(node.expression);
      this.visit(node.thenStatement, owner === null ? region : narrow(region, owner));
      if (node.elseStatement !== undefined) {
        const notOwner = this.notOwnerTest(node.expression);
        this.visit(node.elseStatement, notOwner === null ? region : narrow(region, notOwner));
      }
      return;
    }
    if (ts.isConditionalExpression(node)) {
      this.visit(node.condition, region);
      const owner = this.ownerTest(node.condition);
      this.visit(node.whenTrue, owner === null ? region : narrow(region, owner));
      const notOwner = this.notOwnerTest(node.condition);
      this.visit(node.whenFalse, notOwner === null ? region : narrow(region, notOwner));
      return;
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) {
      this.visit(node.left, region);
      const owner = this.ownerTest(node.left);
      this.visit(node.right, owner === null ? region : narrow(region, owner));
      return;
    }
    if (ts.isVariableDeclaration(node)) {
      if (node.initializer !== undefined) {
        this.visit(node.initializer, region);
        this.bind(node.name, node.initializer);
      }
      return;
    }
    if (ts.isCallExpression(node) && this.passesCtx(node)) {
      this.visit(node.expression, region);
      for (const argument of node.arguments) {
        if (!this.isCtx(argument)) {
          this.visit(argument, region);
        }
      }
      this.callWithCtx(node, region);
      return;
    }
    if (this.isSink(node)) {
      this.record(region);
      return;
    }
    ts.forEachChild(node, (child) => this.visit(child, region));
  }
  statements(statements, region) {
    let current = region;
    for (const statement of statements) {
      this.visit(statement, current);
      if (this.ts.isIfStatement(statement) && statement.elseStatement === undefined && exits(this.ts, statement.thenStatement)) {
        const notOwner = this.notOwnerTest(statement.expression);
        if (notOwner !== null) {
          current = narrow(current, notOwner);
        }
      }
    }
  }
  record(region) {
    if (region === null) {
      this.guarded = false;
      return;
    }
    for (const muse of region.admits) {
      this.admits.add(muse);
    }
  }
  passesCtx(call) {
    return call.arguments.some((argument) => this.isCtx(argument));
  }
  callWithCtx(call, region) {
    const callee = this.sources.resolveFunction(call.expression, this.fn.file);
    const index = call.arguments.findIndex((argument) => this.isCtx(argument));
    if (callee === null || call.arguments.filter((argument) => this.isCtx(argument)).length > 1) {
      this.record(region);
      return;
    }
    const reach = this.sources.reach(callee, index);
    if (!reach.guarded) {
      this.record(region);
      return;
    }
    if (reach.admits.size > 0 || region !== null) {
      this.record(narrow(region, reach.admits));
    }
  }
  isSink(node) {
    const ts = this.ts;
    if (ts.isPropertyAccessExpression(node)) {
      return this.isCtx(node.expression) && node.name.text === "executePrivileged";
    }
    if (ts.isElementAccessExpression(node)) {
      if (!this.isCtx(node.expression)) {
        return false;
      }
      const key = unwrap(ts, node.argumentExpression);
      return !ts.isStringLiteralLike(key) || key.text === "executePrivileged";
    }
    if (ts.isIdentifier(node) && isReference(ts, node)) {
      if (this.privilegedNames.has(node.text)) {
        return true;
      }
      return this.ctxNames.has(node.text) && !isObjectOfAccess(ts, node);
    }
    return false;
  }
  isCtx(node) {
    const value = unwrap(this.ts, node);
    return this.ts.isIdentifier(value) && this.ctxNames.has(value.text);
  }
  isViewer(node) {
    const ts = this.ts;
    const value = unwrap(ts, node);
    if (ts.isIdentifier(value)) {
      return this.viewerNames.has(value.text);
    }
    return ts.isPropertyAccessExpression(value) && value.name.text === "viewer" && this.isCtx(value.expression);
  }
  isPerson(node) {
    const ts = this.ts;
    const value = unwrap(ts, node);
    if (this.isViewer(value)) {
      return true;
    }
    if (ts.isIdentifier(value)) {
      return this.personNames.has(value.text);
    }
    if (ts.isPropertyAccessExpression(value) && value.name.text === "onBehalfOf") {
      return this.isViewer(value.expression);
    }
    if (ts.isConditionalExpression(value)) {
      return this.isPerson(value.whenTrue) && this.isPerson(value.whenFalse);
    }
    if (ts.isBinaryExpression(value) && isFallback(ts, value.operatorToken.kind)) {
      return this.isPerson(value.left) && this.isPerson(value.right);
    }
    return false;
  }
  isMuse(node) {
    const ts = this.ts;
    const value = unwrap(ts, node);
    if (ts.isIdentifier(value)) {
      return this.museNames.has(value.text);
    }
    if (ts.isPropertyAccessExpression(value) && value.name.text === "museId") {
      return this.isPerson(value.expression);
    }
    if (ts.isConditionalExpression(value)) {
      return this.isMuse(value.whenTrue) && this.isMuse(value.whenFalse);
    }
    if (ts.isBinaryExpression(value) && isFallback(ts, value.operatorToken.kind)) {
      return this.isMuse(value.left) && this.isMuse(value.right);
    }
    return false;
  }
  isOwnerRead(node) {
    const value = unwrap(this.ts, node);
    return this.ts.isPropertyAccessExpression(value) && value.name.text === "isOwner" && this.isViewer(value.expression);
  }
  ownerTest(node) {
    const ts = this.ts;
    const value = unwrap(ts, node);
    if (this.isOwnerRead(value)) {
      return new Set;
    }
    if (ts.isIdentifier(value)) {
      const flag = this.ownerFlags.get(value.text);
      return flag === undefined ? null : new Set(flag);
    }
    if (ts.isPrefixUnaryExpression(value) && value.operator === ts.SyntaxKind.ExclamationToken) {
      return this.notOwnerTest(value.operand);
    }
    if (!ts.isBinaryExpression(value)) {
      return null;
    }
    const operator = value.operatorToken.kind;
    if (operator === ts.SyntaxKind.EqualsEqualsEqualsToken || operator === ts.SyntaxKind.EqualsEqualsToken) {
      return this.comparesOwnerToTrue(value) ? new Set : null;
    }
    if (operator === ts.SyntaxKind.BarBarToken) {
      const left = this.ownerTest(value.left);
      const right = this.ownerTest(value.right);
      if (left !== null && right !== null) {
        return union(left, right);
      }
      const leftMuses = left === null ? this.museTest(value.left) : null;
      const rightMuses = right === null ? this.museTest(value.right) : null;
      if (left !== null && rightMuses !== null) {
        return union(left, rightMuses);
      }
      if (leftMuses !== null && right !== null) {
        return union(leftMuses, right);
      }
      return null;
    }
    if (operator === ts.SyntaxKind.AmpersandAmpersandToken) {
      const left = this.ownerTest(value.left);
      const right = this.ownerTest(value.right);
      if (left !== null && right !== null) {
        return intersect(left, right);
      }
      return left ?? right;
    }
    return null;
  }
  notOwnerTest(node) {
    const ts = this.ts;
    const value = unwrap(ts, node);
    if (ts.isPrefixUnaryExpression(value) && value.operator === ts.SyntaxKind.ExclamationToken) {
      return this.ownerTest(value.operand);
    }
    if (!ts.isBinaryExpression(value)) {
      return null;
    }
    const operator = value.operatorToken.kind;
    if (operator === ts.SyntaxKind.ExclamationEqualsEqualsToken || operator === ts.SyntaxKind.ExclamationEqualsToken) {
      return this.comparesOwnerToTrue(value) ? new Set : null;
    }
    if (operator === ts.SyntaxKind.AmpersandAmpersandToken) {
      const left = this.notOwnerTest(value.left);
      const right = this.notOwnerTest(value.right);
      if (left !== null && right !== null) {
        return union(left, right);
      }
      const leftMuses = left === null ? this.notMuseTest(value.left) : null;
      const rightMuses = right === null ? this.notMuseTest(value.right) : null;
      if (left !== null && rightMuses !== null) {
        return union(left, rightMuses);
      }
      if (leftMuses !== null && right !== null) {
        return union(leftMuses, right);
      }
      return null;
    }
    if (operator === ts.SyntaxKind.BarBarToken) {
      const left = this.notOwnerTest(value.left);
      const right = this.notOwnerTest(value.right);
      if (left !== null && right !== null) {
        return intersect(left, right);
      }
      return left ?? right;
    }
    return null;
  }
  comparesOwnerToTrue(comparison) {
    const ts = this.ts;
    const left = unwrap(ts, comparison.left);
    const right = unwrap(ts, comparison.right);
    return this.isOwnerRead(left) && right.kind === ts.SyntaxKind.TrueKeyword || this.isOwnerRead(right) && left.kind === ts.SyntaxKind.TrueKeyword;
  }
  museTest(node) {
    const ts = this.ts;
    const value = unwrap(ts, node);
    if (ts.isBinaryExpression(value)) {
      const operator = value.operatorToken.kind;
      if (operator === ts.SyntaxKind.EqualsEqualsEqualsToken || operator === ts.SyntaxKind.EqualsEqualsToken) {
        return this.museLiteral(value);
      }
      if (operator === ts.SyntaxKind.BarBarToken) {
        const left = this.museTest(value.left);
        const right = this.museTest(value.right);
        return left !== null && right !== null ? union(left, right) : null;
      }
      return null;
    }
    if (ts.isCallExpression(value) && ts.isPropertyAccessExpression(value.expression) && ["includes", "has"].includes(value.expression.name.text) && value.arguments.length === 1 && this.isMuse(value.arguments[0])) {
      return this.sources.stringList(value.expression.expression, this.fn.file);
    }
    return null;
  }
  notMuseTest(node) {
    const ts = this.ts;
    const value = unwrap(ts, node);
    if (ts.isPrefixUnaryExpression(value) && value.operator === ts.SyntaxKind.ExclamationToken) {
      return this.museTest(value.operand);
    }
    if (ts.isBinaryExpression(value)) {
      const operator = value.operatorToken.kind;
      if (operator === ts.SyntaxKind.ExclamationEqualsEqualsToken || operator === ts.SyntaxKind.ExclamationEqualsToken) {
        return this.museLiteral(value);
      }
      if (operator === ts.SyntaxKind.AmpersandAmpersandToken) {
        const left = this.notMuseTest(value.left);
        const right = this.notMuseTest(value.right);
        return left !== null && right !== null ? union(left, right) : null;
      }
    }
    return null;
  }
  museLiteral(comparison) {
    const ts = this.ts;
    const left = unwrap(ts, comparison.left);
    const right = unwrap(ts, comparison.right);
    if (this.isMuse(left) && ts.isStringLiteralLike(right)) {
      return new Set([right.text]);
    }
    if (this.isMuse(right) && ts.isStringLiteralLike(left)) {
      return new Set([left.text]);
    }
    return null;
  }
  bind(name, initializer) {
    const ts = this.ts;
    if (ts.isObjectBindingPattern(name)) {
      if (this.isCtx(initializer)) {
        this.bindCtxPattern(name);
      }
      return;
    }
    if (!ts.isIdentifier(name)) {
      return;
    }
    if (this.isViewer(initializer)) {
      this.viewerNames.add(name.text);
    } else if (this.isPerson(initializer)) {
      this.personNames.add(name.text);
    } else if (this.isMuse(initializer)) {
      this.museNames.add(name.text);
    } else {
      const owner = this.ownerTest(initializer);
      if (owner !== null) {
        this.ownerFlags.set(name.text, owner);
      }
    }
  }
  bindCtxPattern(pattern) {
    const ts = this.ts;
    for (const element of pattern.elements) {
      if (element.dotDotDotToken !== undefined) {
        if (ts.isIdentifier(element.name)) {
          this.ctxNames.add(element.name.text);
        }
        continue;
      }
      const key = element.propertyName ?? element.name;
      const property = ts.isIdentifier(key) || ts.isStringLiteralLike(key) ? key.text : null;
      if (!ts.isIdentifier(element.name)) {
        if (property === "executePrivileged") {
          this.guarded = false;
        }
        continue;
      }
      if (property === "viewer") {
        this.viewerNames.add(element.name.text);
      } else if (property === "executePrivileged" || property === null) {
        this.privilegedNames.add(element.name.text);
      }
    }
  }
}
function narrow(region, admits) {
  return { admits: region === null ? new Set(admits) : intersect(region.admits, admits) };
}
function union(left, right) {
  return new Set([...left, ...right]);
}
function intersect(left, right) {
  return new Set([...left].filter((value) => right.has(value)));
}
function exits(ts, statement) {
  if (ts.isThrowStatement(statement) || ts.isReturnStatement(statement)) {
    return true;
  }
  return ts.isBlock(statement) && statement.statements.some((inner) => ts.isThrowStatement(inner) || ts.isReturnStatement(inner));
}
function unwrap(ts, node) {
  let value = node;
  for (;; ) {
    if (ts.isParenthesizedExpression(value) || ts.isAsExpression(value) || ts.isSatisfiesExpression(value) || ts.isNonNullExpression(value) || ts.isTypeAssertionExpression(value) || ts.isAwaitExpression(value)) {
      value = value.expression;
      continue;
    }
    return value;
  }
}
function isFallback(ts, operator) {
  return operator === ts.SyntaxKind.QuestionQuestionToken || operator === ts.SyntaxKind.BarBarToken;
}
function isFunctionLike(ts, node) {
  return ts.isArrowFunction(node) || ts.isFunctionExpression(node) || ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node);
}
function isExported(ts, statement) {
  return ts.canHaveModifiers(statement) && (ts.getModifiers(statement) ?? []).some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword);
}
function propertyName(ts, name) {
  if (ts.isIdentifier(name) || ts.isStringLiteralLike(name) || ts.isNumericLiteral(name)) {
    return name.text;
  }
  return null;
}
function isObjectOfAccess(ts, node) {
  const parent = node.parent;
  return (ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) && parent.expression === node;
}
function isReference(ts, node) {
  const parent = node.parent;
  if (ts.isPropertyAccessExpression(parent) && parent.name === node) {
    return false;
  }
  if ((ts.isParameter(parent) || ts.isVariableDeclaration(parent) || ts.isFunctionDeclaration(parent) || ts.isFunctionExpression(parent) || ts.isMethodDeclaration(parent) || ts.isPropertyAssignment(parent) || ts.isPropertyDeclaration(parent) || ts.isClassDeclaration(parent)) && parent.name === node) {
    return false;
  }
  if (ts.isBindingElement(parent) && (parent.name === node || parent.propertyName === node)) {
    return false;
  }
  return !(ts.isLabeledStatement(parent) || ts.isBreakOrContinueStatement(parent));
}
function isWithin(root, candidate) {
  const rel = relative(root, candidate);
  return rel === "" || !rel.startsWith("..") && !rel.startsWith("/");
}
function isFile(path) {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

// src/validate-server-actions.ts
import { existsSync as existsSync2, statSync as statSync2 } from "fs";
import {
  basename,
  dirname as dirname2,
  extname as extname2,
  join as join2,
  normalize,
  relative as relative2,
  resolve as resolve2
} from "path";
var REASON_IMPORT_PRIVILEGED_IMPLEMENTATION = "web artifact action code must not import `server/src/privileged.ts`. " + "Import descriptors from `@space/privileged` and call `ctx.executePrivileged(...)` instead.";
var REASON_HOST_MODULE_IMPORT = "web artifact action code must not import Node/Bun host modules. " + "Move host-only behavior into `server/src/privileged.ts` and expose it through a typed privileged function.";
var REASON_PROCESS_GLOBAL = "web artifact action code must not read the `process` global. " + "Use the fixed ctx API, or move host-only behavior into a privileged function.";
var REASON_BUN_GLOBAL = "web artifact action code must not read the `Bun` global. " + "Use the fixed ctx API, or move host-only behavior into a privileged function.";
var REASON_REQUIRE_CALL = "web artifact action code must not call `require(...)`. " + "Use static portable imports, or move host-only behavior into a privileged function.";
var REASON_DYNAMIC_IMPORT = "web artifact action code must not call dynamic `import(...)`. " + "Use static portable imports so the build can validate portability.";
var REASON_SUBPROCESS_API = "web artifact action code must not use subprocess APIs. " + "Move subprocess or host-command behavior into `server/src/privileged.ts`.";
var REASON_EVAL_API = "web artifact action code must not use eval-like dynamic code execution.";
var HOST_MODULES = new Set([
  "bun",
  "bun:ffi",
  "bun:jsc",
  "child_process",
  "cluster",
  "crypto",
  "dns",
  "fs",
  "fs/promises",
  "module",
  "net",
  "node:child_process",
  "node:cluster",
  "node:crypto",
  "node:dns",
  "node:fs",
  "node:fs/promises",
  "node:module",
  "node:net",
  "node:os",
  "node:path",
  "node:process",
  "node:readline",
  "node:stream",
  "node:tls",
  "node:url",
  "node:util",
  "node:vm",
  "node:worker_threads",
  "os",
  "path",
  "process",
  "readline",
  "stream",
  "tls",
  "url",
  "util",
  "vm",
  "worker_threads"
]);
async function checkServerActionGraphAsync(serverDir) {
  const root = resolve2(serverDir);
  const entry = join2(root, "src", "actions.ts");
  if (!existsSync2(entry)) {
    return null;
  }
  const stack = [entry];
  const seen = new Set;
  while (stack.length > 0) {
    const filePath = stack.pop();
    const canonical = resolve2(filePath);
    if (seen.has(canonical)) {
      continue;
    }
    seen.add(canonical);
    const content = await Bun.file(canonical).text();
    const sourceViolation = checkServerActionSource(content);
    if (sourceViolation !== null) {
      return { filePath: canonical, reason: sourceViolation };
    }
    for (const ref of collectImportReferences(stripComments(content))) {
      if (isHostModuleSpecifier(ref.specifier)) {
        return { filePath: canonical, reason: REASON_HOST_MODULE_IMPORT };
      }
      if (ref.typeOnly) {
        continue;
      }
      if (!isRelativeSpecifier(ref.specifier)) {
        continue;
      }
      const target = resolveImport(canonical, ref.specifier);
      if (target === null) {
        continue;
      }
      if (!isWithin2(root, target)) {
        continue;
      }
      if (isPrivilegedImplementationPath(target)) {
        return {
          filePath: canonical,
          reason: REASON_IMPORT_PRIVILEGED_IMPLEMENTATION
        };
      }
      stack.push(target);
    }
  }
  return null;
}
var CALL_EXPRESSION = /[A-Za-z0-9_$)\]]\s*\(/;
var EXECUTABLE_KEYWORD = /\b(throw|await|delete|yield|for|while|if|switch|do|new)\b/;
var EMPTY_ACTIONS_EXPORT = /\bexport\s+const\s+Actions\s*(?::\s*[^=;]+)?=\s*\{\s*\}\s*(?:satisfies\s+[^;]+)?;?/;
function analyzeServerActionsShape(content) {
  const stripped = stripCommentsAndStrings(content);
  if (!EMPTY_ACTIONS_EXPORT.test(stripped)) {
    return { clientOnly: false, reason: "module exports server actions" };
  }
  for (const ref of collectImportReferences(stripComments(content))) {
    if (!ref.typeOnly) {
      return {
        clientOnly: false,
        reason: "module imports runtime (value) modules"
      };
    }
  }
  if (/`/.test(stripComments(content))) {
    return { clientOnly: false, reason: "module uses template literals" };
  }
  if (CALL_EXPRESSION.test(stripped)) {
    return { clientOnly: false, reason: "module contains a function call" };
  }
  if (EXECUTABLE_KEYWORD.test(stripped)) {
    return {
      clientOnly: false,
      reason: "module contains top-level executable statements"
    };
  }
  return { clientOnly: true, reason: null };
}
function checkServerActionSource(content) {
  const stripped = stripCommentsAndStrings(content);
  if (/\bprocess\b/.test(stripped)) {
    return REASON_PROCESS_GLOBAL;
  }
  if (/\bBun\b/.test(stripped)) {
    return REASON_BUN_GLOBAL;
  }
  if (/\brequire\s*\(/.test(stripped)) {
    return REASON_REQUIRE_CALL;
  }
  if (/\bimport\s*\(/.test(stripped)) {
    return REASON_DYNAMIC_IMPORT;
  }
  if (/(?<![\w$.])(spawn|spawnSync|exec|execFile|execFileSync|execSync)\s*\(/.test(stripped)) {
    return REASON_SUBPROCESS_API;
  }
  if (/\b(eval|Function)\s*\(/.test(stripped)) {
    return REASON_EVAL_API;
  }
  return null;
}
function collectImportReferences(source) {
  const refs = [];
  const importFrom = /\bimport\s+(type\s+)?(?:[^'";]*?\s+from\s+)?["']([^"']+)["']/g;
  let match;
  while ((match = importFrom.exec(source)) !== null) {
    refs.push({
      specifier: match[2],
      typeOnly: match[1] !== undefined
    });
  }
  const exportFrom = /\bexport\s+(type\s+)?(?:[^'";]*?\s+from\s+)["']([^"']+)["']/g;
  while ((match = exportFrom.exec(source)) !== null) {
    refs.push({
      specifier: match[2],
      typeOnly: match[1] !== undefined
    });
  }
  return refs;
}
function isRelativeSpecifier(specifier) {
  return specifier.startsWith("./") || specifier.startsWith("../");
}
function isHostModuleSpecifier(specifier) {
  return specifier.startsWith("node:") || specifier.startsWith("bun:") || HOST_MODULES.has(specifier);
}
function isPrivilegedImplementationPath(path) {
  const normalized = normalize(path);
  return basename(normalized) === "privileged.ts";
}
function resolveImport(importerPath, specifier) {
  const base = resolve2(dirname2(importerPath), specifier);
  const candidates = [];
  if (extname2(base) !== "") {
    candidates.push(base);
  } else {
    candidates.push(`${base}.ts`, `${base}.tsx`, `${base}.js`, join2(base, "index.ts"));
  }
  for (const candidate of candidates) {
    try {
      const stats = statSync2(candidate);
      if (stats.isFile()) {
        return resolve2(candidate);
      }
    } catch {
      continue;
    }
  }
  return null;
}
function isWithin2(root, candidate) {
  const rel = relative2(root, candidate);
  return rel === "" || !rel.startsWith("..") && !rel.startsWith("/");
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

// src/validate-input-limits.ts
import { createRequire } from "module";
import { join as join3 } from "path";
var NON_TEXT_TYPES = new Set(["range", "date", "time", "datetime-local", "month", "week", "color", "checkbox", "radio", "file", "hidden"]);
function loadTypeScript(spaceDir) {
  try {
    return createRequire(join3(spaceDir, "package.json"))("typescript");
  } catch {
    return null;
  }
}
var UNIT_PRESERVING_FUNCTIONS = new Set(["Number", "String", "parseInt", "parseFloat"]);
var UNIT_PRESERVING_METHODS = new Set(["trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toString"]);
var INPUT_LIMITS_GUIDANCE = "Give every form input the server's own limits: `const FIELDS = actionFields<typeof Actions>();` with " + '`import { actionFields } from "@hatch/space-sdk/fields" with { type: "macro" }`, then spread the request field it feeds ' + "onto the input. Put any limit an input needs into the action's request schema.";

// src/validate-server-actions-cli.ts
function arg(name) {
  const flag = `--${name}=`;
  for (const raw of process.argv.slice(2)) {
    if (raw.startsWith(flag)) {
      return raw.slice(flag.length);
    }
  }
  return;
}
var serverDir = arg("server-dir");
if (!serverDir) {
  process.stderr.write(`usage: validate-server-actions.js --server-dir=<path> [--privileged-actions]
`);
  process.exit(2);
}
var readsPrivilegedActions = process.argv.slice(2).includes("--privileged-actions");
async function main() {
  try {
    const dirStat = await stat(serverDir).catch(() => null);
    if (!dirStat || !dirStat.isDirectory()) {
      process.stdout.write(JSON.stringify({
        ok: true,
        files: 0,
        clientOnly: true,
        hasServerActions: false,
        privilegedActions: []
      }) + `
`);
      return 0;
    }
    const violation = await checkServerActionGraphAsync(serverDir);
    if (violation !== null) {
      process.stderr.write(`${relative3(serverDir, violation.filePath)}: ${violation.reason}
`);
      return 1;
    }
    const actionsSource = await Bun.file(join4(serverDir, "src", "actions.ts")).text().catch(() => "");
    const shape = analyzeServerActionsShape(actionsSource);
    if (shape.clientOnly) {
      const privilegedStat = await stat(join4(serverDir, "src", "privileged.ts")).catch(() => null);
      if (privilegedStat?.isFile()) {
        process.stderr.write("client-only web artifact (no server actions) must not include " + "server/src/privileged.ts; remove it, or add a server action to " + `make this a server-backed artifact.
`);
        return 1;
      }
    }
    const privilegedActions = !readsPrivilegedActions ? null : shape.clientOnly ? [] : readPrivilegedActions(serverDir);
    process.stdout.write(JSON.stringify({
      ok: true,
      clientOnly: shape.clientOnly,
      hasServerActions: !shape.clientOnly,
      ...privilegedActions !== null ? { privilegedActions } : {}
    }) + `
`);
    return 0;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`validate-server-actions fatal: ${message}
`);
    return 2;
  }
}
function readPrivilegedActions(serverDir) {
  const ts = loadTypeScript(dirname3(resolve3(serverDir)));
  if (ts === null) {
    return null;
  }
  try {
    return analyzePrivilegedActions(ts, serverDir);
  } catch (err) {
    process.stderr.write(`validate-server-actions: privileged actions unread: ${err instanceof Error ? err.message : String(err)}
`);
    return null;
  }
}
main().then((code) => process.exit(code), (err) => {
  process.stderr.write(`validate-server-actions fatal: ${String(err)}
`);
  process.exit(2);
});
