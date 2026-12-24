import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, relative, resolve } from "node:path";
import type * as TS from "typescript";

import { actionDescription } from "../../sdk/src/server-contract";

type Ts = typeof TS;
type FunctionLike =
  | TS.ArrowFunction
  | TS.FunctionExpression
  | TS.FunctionDeclaration
  | TS.MethodDeclaration;

/**
 * One action in `Actions` whose definition declares privileged contracts, so
 * its handler can call `ctx.executePrivileged`, and who its code lets reach
 * those calls.
 */
export interface PrivilegedAction {
  /** The action's key in `Actions`, as the source writes it. */
  readonly name: string;
  /** The builder's description, as the action catalog shows it. */
  readonly description?: string;
  /**
   * `owner` when every privileged call the handler can reach runs only after
   * a check that the viewer is the owner (`ctx.viewer?.isOwner === true`);
   * `none` when one can run for anyone else, or the definition can't be read.
   */
  readonly check: "owner" | "none";
  /**
   * The Muse IDs an `owner` check also lets through: the people the action
   * compares the verified viewer's `museId`, or `onBehalfOf.museId`, against.
   */
  readonly admits: readonly string[];
}

const PRIVILEGED_CONTRACT_MODULE = join(".generated", "privileged.contract.ts");
const MAX_RESOLVE_DEPTH = 16;

/**
 * The privileged actions of the Space whose server source is `serverDir`,
 * read with `ts`, the Space's own TypeScript, without running any of it.
 * While the Space has privileged contracts, an `Actions` entry whose
 * definition can't be traced counts as a privileged action with no check,
 * and an `Actions` map whose entries can't all be listed throws, so its
 * build records that it couldn't trace them rather than a shorter list.
 */
export function analyzePrivilegedActions(
  ts: Ts,
  serverDir: string,
): PrivilegedAction[] {
  const root = resolve(serverDir);
  const sources = new Sources(ts, root);
  const hasContracts = existsSync(join(root, PRIVILEGED_CONTRACT_MODULE));
  const entry = sources.file(join(root, "src", "actions.ts"));
  const exported =
    entry === null
      ? null
      : (sources.exported(entry, "Actions", 0) ?? sources.exported(entry, "default", 0));
  const entries = exported === null ? null : sources.entries(exported.node, exported.file, 0);
  if (entries === null) {
    if (hasContracts) {
      throw new Error("couldn't trace every entry of the Space's Actions map");
    }
    return [];
  }
  const actions: PrivilegedAction[] = [];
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
    const reach =
      handler === null ? { guarded: false, admits: new Set<string>() } : sources.reach(handler, 0);
    actions.push({
      name,
      ...(description !== undefined ? { description } : {}),
      check: reach.guarded ? "owner" : "none",
      admits: reach.guarded ? [...reach.admits].sort() : [],
    });
  }
  return actions;
}

interface Located<T extends TS.Node> {
  readonly node: T;
  readonly file: TS.SourceFile;
}

interface Entry {
  readonly name: string;
  readonly value: TS.Expression | null;
  readonly file: TS.SourceFile;
}

interface Definition {
  readonly spec: TS.ObjectLiteralExpression;
  readonly file: TS.SourceFile;
}

interface Reach {
  readonly guarded: boolean;
  readonly admits: Set<string>;
}

class Sources {
  private readonly files = new Map<string, TS.SourceFile | null>();
  private readonly reaches = new Map<string, Reach | "pending">();

  constructor(
    private readonly ts: Ts,
    private readonly root: string,
  ) {}

  file(path: string): TS.SourceFile | null {
    const canonical = resolve(path);
    if (this.files.has(canonical)) {
      return this.files.get(canonical)!;
    }
    let parsed: TS.SourceFile | null = null;
    if (isWithin(this.root, canonical) && isFile(canonical)) {
      const kind = canonical.endsWith(".tsx") ? this.ts.ScriptKind.TSX : this.ts.ScriptKind.TS;
      parsed = this.ts.createSourceFile(
        canonical,
        readFileSync(canonical, "utf8"),
        this.ts.ScriptTarget.Latest,
        true,
        kind,
      );
    }
    this.files.set(canonical, parsed);
    return parsed;
  }

  exported(file: TS.SourceFile, name: string, depth: number): Located<TS.Node> | null {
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

  local(file: TS.SourceFile, name: string, depth: number): Located<TS.Node> | null {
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
      let imported: string | null = null;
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

  /**
   * The entries of the object `node` resolves to, or `null` when they can't
   * all be listed: it isn't an object literal, or one of its members is a
   * spread of anything else, has a computed name, or is an accessor or a
   * method.
   */
  entries(node: TS.Node, file: TS.SourceFile, depth: number): Entry[] | null {
    const ts = this.ts;
    const value = this.resolveValue(node, file, depth);
    if (value === null || !ts.isObjectLiteralExpression(value.node)) {
      return null;
    }
    const entries: Entry[] = [];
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

  definition(node: TS.Expression, file: TS.SourceFile): Definition | null {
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

  declaresPrivileged(spec: TS.ObjectLiteralExpression, file: TS.SourceFile): boolean {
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

  description(spec: TS.ObjectLiteralExpression, file: TS.SourceFile): string | undefined {
    const member = this.member(spec, "description");
    if (member === null) {
      return undefined;
    }
    const value = this.resolveValue(member, file, 0);
    if (value === null || !this.ts.isStringLiteralLike(value.node)) {
      return undefined;
    }
    return actionDescription({ description: value.node.text });
  }

  handler(spec: TS.ObjectLiteralExpression, file: TS.SourceFile): Located<FunctionLike> | null {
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

  /**
   * Whether every privileged call `fn` can reach, with its parameter
   * `ctxIndex` as the action's `ctx`, follows an owner check, and the Muse
   * IDs those checks also let through.
   */
  reach(fn: Located<FunctionLike>, ctxIndex: number): Reach {
    const key = `${fn.file.fileName}:${fn.node.pos}:${ctxIndex}`;
    const known = this.reaches.get(key);
    if (known === "pending") {
      return { guarded: false, admits: new Set() };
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

  resolveFunction(node: TS.Expression, file: TS.SourceFile): Located<FunctionLike> | null {
    const value = this.resolveValue(node, file, 0);
    if (value === null || !isFunctionLike(this.ts, value.node) || value.node.body === undefined) {
      return null;
    }
    return { node: value.node, file: value.file };
  }

  stringList(node: TS.Expression, file: TS.SourceFile): Set<string> | null {
    const ts = this.ts;
    const value = this.resolveValue(node, file, 0);
    if (value === null) {
      return null;
    }
    let list: TS.Node = value.node;
    if (ts.isNewExpression(list) && ts.isIdentifier(list.expression) && list.expression.text === "Set" && list.arguments?.length === 1) {
      const inner = this.resolveValue(list.arguments[0]!, value.file, 1);
      if (inner === null) {
        return null;
      }
      list = inner.node;
    }
    if (!ts.isArrayLiteralExpression(list)) {
      return null;
    }
    const strings = new Set<string>();
    for (const element of list.elements) {
      if (!ts.isStringLiteralLike(element)) {
        return null;
      }
      strings.add(element.text);
    }
    return strings;
  }

  private names(spec: TS.ObjectLiteralExpression, name: string): boolean {
    return spec.properties.some(
      (property) => property.name !== undefined && propertyName(this.ts, property.name) === name,
    );
  }

  private member(spec: TS.ObjectLiteralExpression, name: string): TS.Expression | null {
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

  private resolveValue(node: TS.Node, file: TS.SourceFile, depth: number): Located<TS.Node> | null {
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

  private declaredIn(statement: TS.Statement, name: string, file: TS.SourceFile): Located<TS.Node> | null {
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

  private module(importer: TS.SourceFile, specifier: string): TS.SourceFile | null {
    const base =
      specifier === "@space/privileged"
        ? join(this.root, ".generated", "privileged.contract")
        : specifier.startsWith("./") || specifier.startsWith("../")
          ? resolve(dirname(importer.fileName), specifier)
          : null;
    if (base === null) {
      return null;
    }
    const candidates =
      extname(base) === ".ts" || extname(base) === ".tsx"
        ? [base]
        : [`${base}.ts`, `${base}.tsx`, join(base, "index.ts"), base.replace(/\.js$/, ".ts")];
    for (const candidate of candidates) {
      const parsed = this.file(candidate);
      if (parsed !== null) {
        return parsed;
      }
    }
    return null;
  }
}

interface Region {
  readonly admits: ReadonlySet<string>;
}

class HandlerWalk {
  private readonly ctxNames = new Set<string>();
  private readonly viewerNames = new Set<string>();
  private readonly personNames = new Set<string>();
  private readonly museNames = new Set<string>();
  private readonly privilegedNames = new Set<string>();
  private readonly ownerFlags = new Map<string, Set<string>>();
  private guarded = true;
  private readonly admits = new Set<string>();

  constructor(
    private readonly ts: Ts,
    private readonly sources: Sources,
    private readonly fn: Located<FunctionLike>,
    ctxIndex: number,
  ) {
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

  run(): Reach {
    const body = this.fn.node.body;
    if (body !== undefined) {
      this.visit(body, null);
    }
    return { guarded: this.guarded, admits: this.admits };
  }

  private visit(node: TS.Node, region: Region | null): void {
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

  private statements(statements: TS.NodeArray<TS.Statement>, region: Region | null): void {
    let current = region;
    for (const statement of statements) {
      this.visit(statement, current);
      if (
        this.ts.isIfStatement(statement) &&
        statement.elseStatement === undefined &&
        exits(this.ts, statement.thenStatement)
      ) {
        const notOwner = this.notOwnerTest(statement.expression);
        if (notOwner !== null) {
          current = narrow(current, notOwner);
        }
      }
    }
  }

  private record(region: Region | null): void {
    if (region === null) {
      this.guarded = false;
      return;
    }
    for (const muse of region.admits) {
      this.admits.add(muse);
    }
  }

  private passesCtx(call: TS.CallExpression): boolean {
    return call.arguments.some((argument) => this.isCtx(argument));
  }

  private callWithCtx(call: TS.CallExpression, region: Region | null): void {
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

  private isSink(node: TS.Node): boolean {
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

  private isCtx(node: TS.Node): boolean {
    const value = unwrap(this.ts, node);
    return this.ts.isIdentifier(value) && this.ctxNames.has(value.text);
  }

  private isViewer(node: TS.Node): boolean {
    const ts = this.ts;
    const value = unwrap(ts, node);
    if (ts.isIdentifier(value)) {
      return this.viewerNames.has(value.text);
    }
    return ts.isPropertyAccessExpression(value) && value.name.text === "viewer" && this.isCtx(value.expression);
  }

  private isPerson(node: TS.Node): boolean {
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

  private isMuse(node: TS.Node): boolean {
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

  private isOwnerRead(node: TS.Node): boolean {
    const value = unwrap(this.ts, node);
    return (
      this.ts.isPropertyAccessExpression(value) &&
      value.name.text === "isOwner" &&
      this.isViewer(value.expression)
    );
  }

  private ownerTest(node: TS.Expression): Set<string> | null {
    const ts = this.ts;
    const value = unwrap(ts, node);
    if (this.isOwnerRead(value)) {
      return new Set();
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
      return this.comparesOwnerToTrue(value) ? new Set() : null;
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

  private notOwnerTest(node: TS.Expression): Set<string> | null {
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
      return this.comparesOwnerToTrue(value) ? new Set() : null;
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

  private comparesOwnerToTrue(comparison: TS.BinaryExpression): boolean {
    const ts = this.ts;
    const left = unwrap(ts, comparison.left);
    const right = unwrap(ts, comparison.right);
    return (
      (this.isOwnerRead(left) && right.kind === ts.SyntaxKind.TrueKeyword) ||
      (this.isOwnerRead(right) && left.kind === ts.SyntaxKind.TrueKeyword)
    );
  }

  private museTest(node: TS.Expression): Set<string> | null {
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
    if (
      ts.isCallExpression(value) &&
      ts.isPropertyAccessExpression(value.expression) &&
      ["includes", "has"].includes(value.expression.name.text) &&
      value.arguments.length === 1 &&
      this.isMuse(value.arguments[0]!)
    ) {
      return this.sources.stringList(value.expression.expression, this.fn.file);
    }
    return null;
  }

  private notMuseTest(node: TS.Expression): Set<string> | null {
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

  private museLiteral(comparison: TS.BinaryExpression): Set<string> | null {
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

  private bind(name: TS.BindingName, initializer: TS.Expression): void {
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

  private bindCtxPattern(pattern: TS.ObjectBindingPattern): void {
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

function narrow(region: Region | null, admits: ReadonlySet<string>): Region {
  return { admits: region === null ? new Set(admits) : intersect(region.admits, admits) };
}

function union(left: ReadonlySet<string>, right: ReadonlySet<string>): Set<string> {
  return new Set([...left, ...right]);
}

function intersect(left: ReadonlySet<string>, right: ReadonlySet<string>): Set<string> {
  return new Set([...left].filter((value) => right.has(value)));
}

function exits(ts: Ts, statement: TS.Statement): boolean {
  if (ts.isThrowStatement(statement) || ts.isReturnStatement(statement)) {
    return true;
  }
  return (
    ts.isBlock(statement) &&
    statement.statements.some((inner) => ts.isThrowStatement(inner) || ts.isReturnStatement(inner))
  );
}

function unwrap(ts: Ts, node: TS.Node): TS.Node {
  let value = node;
  for (;;) {
    if (
      ts.isParenthesizedExpression(value) ||
      ts.isAsExpression(value) ||
      ts.isSatisfiesExpression(value) ||
      ts.isNonNullExpression(value) ||
      ts.isTypeAssertionExpression(value) ||
      ts.isAwaitExpression(value)
    ) {
      value = value.expression;
      continue;
    }
    return value;
  }
}

function isFallback(ts: Ts, operator: TS.SyntaxKind): boolean {
  return operator === ts.SyntaxKind.QuestionQuestionToken || operator === ts.SyntaxKind.BarBarToken;
}

function isFunctionLike(ts: Ts, node: TS.Node): node is FunctionLike {
  return (
    ts.isArrowFunction(node) ||
    ts.isFunctionExpression(node) ||
    ts.isFunctionDeclaration(node) ||
    ts.isMethodDeclaration(node)
  );
}

function isExported(ts: Ts, statement: TS.Statement): boolean {
  return (
    ts.canHaveModifiers(statement) &&
    (ts.getModifiers(statement) ?? []).some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword)
  );
}

function propertyName(ts: Ts, name: TS.PropertyName): string | null {
  if (ts.isIdentifier(name) || ts.isStringLiteralLike(name) || ts.isNumericLiteral(name)) {
    return name.text;
  }
  return null;
}

function isObjectOfAccess(ts: Ts, node: TS.Identifier): boolean {
  const parent = node.parent;
  return (
    (ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) &&
    parent.expression === node
  );
}

function isReference(ts: Ts, node: TS.Identifier): boolean {
  const parent = node.parent;
  if (ts.isPropertyAccessExpression(parent) && parent.name === node) {
    return false;
  }
  if (
    (ts.isParameter(parent) ||
      ts.isVariableDeclaration(parent) ||
      ts.isFunctionDeclaration(parent) ||
      ts.isFunctionExpression(parent) ||
      ts.isMethodDeclaration(parent) ||
      ts.isPropertyAssignment(parent) ||
      ts.isPropertyDeclaration(parent) ||
      ts.isClassDeclaration(parent)) &&
    parent.name === node
  ) {
    return false;
  }
  if (ts.isBindingElement(parent) && (parent.name === node || parent.propertyName === node)) {
    return false;
  }
  return !(ts.isLabeledStatement(parent) || ts.isBreakOrContinueStatement(parent));
}

function isWithin(root: string, candidate: string): boolean {
  const rel = relative(root, candidate);
  return rel === "" || (!rel.startsWith("..") && !rel.startsWith("/"));
}

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}
