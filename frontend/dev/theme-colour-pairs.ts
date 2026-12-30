import { readdirSync, readFileSync } from 'node:fs';
import ts from 'typescript';

// Collects the text and background colours that the components put together. It
// follows nesting inside one component and class names kept in constants, lookup
// tables and helper functions. It does not follow one component into another, so
// text without a background of its own is reported on the page surfaces.

export type ColourPair = { text: string; backgrounds: string[]; where: string };

type Conditions = Record<string, boolean>;
type ClassSet = { classes: string; when: Conditions };
type Context = { text: string; backgrounds: string[]; when: Conditions };
type Scope = { file: ts.SourceFile; seen: ReadonlySet<ts.Node> };

const page: Context[] = ['--surface-0', '--surface-1'].map((surface) => ({
  text: '--text-primary',
  backgrounds: [surface],
  when: {},
}));
const colourToken =
  /^(text|bg)-(?:(white|black|transparent|(?:[a-z]+)-(?:50|[1-9]00|950))|\[var\((--[\w-]+)\)\])(?:\/(\d+))?$/;
const viewportVariant = /^(?:max-)?(?:sm|md|lg|xl|2xl|print)$/;

function merge(left: Conditions, right: Conditions): Conditions | null {
  for (const [key, value] of Object.entries(right)) {
    if (key in left && left[key] !== value) return null;
  }
  return { ...left, ...right };
}

function join(left: ClassSet[], right: ClassSet[]): ClassSet[] {
  return left.flatMap((a) =>
    right.flatMap((b) => {
      const when = merge(a.when, b.when);
      return when ? [{ classes: a.classes + b.classes, when }] : [];
    }),
  );
}

function assume(sets: ClassSet[], condition: ts.Expression, value: boolean): ClassSet[] {
  let test = condition;
  let expected = value;
  while (
    ts.isParenthesizedExpression(test) ||
    (ts.isPrefixUnaryExpression(test) && test.operator === ts.SyntaxKind.ExclamationToken)
  ) {
    if (ts.isPrefixUnaryExpression(test)) {
      expected = !expected;
      test = test.operand;
    } else test = test.expression;
  }
  return join(sets, [{ classes: '', when: { [test.getText()]: expected } }]);
}

function isText(node: ts.Expression | undefined): boolean {
  if (!node || ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node) || ts.isJsxFragment(node)) return false;
  if (ts.isParenthesizedExpression(node)) return isText(node.expression);
  if (ts.isConditionalExpression(node)) return isText(node.whenTrue) || isText(node.whenFalse);
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken)
    return isText(node.right);
  if (ts.isCallExpression(node)) return !/<\w/.test(node.getText());
  return node.kind !== ts.SyntaxKind.NullKeyword;
}

function holdsText(node: ts.JsxElement | ts.JsxSelfClosingElement): boolean {
  if (ts.isJsxSelfClosingElement(node))
    return /^<(?:input|textarea)\b/.test(node.getText()) && !/\btype="(?:checkbox|radio)"/.test(node.getText());
  return node.children.some((child) =>
    ts.isJsxText(child) ? Boolean(child.text.trim()) : ts.isJsxExpression(child) && isText(child.expression),
  );
}

export function collectColourPairs(sources: ReadonlyMap<string, string>): ColourPair[] {
  const files = [...sources].map(([name, text]) =>
    ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX),
  );
  const declarations = new Map<string, ts.Node[]>();
  for (const file of files) {
    const visit = (node: ts.Node) => {
      if ((ts.isVariableDeclaration(node) || ts.isFunctionDeclaration(node)) && node.name && ts.isIdentifier(node.name)) {
        const value = ts.isVariableDeclaration(node) ? node.initializer : node;
        if (value) declarations.set(node.name.text, [...(declarations.get(node.name.text) ?? []), value]);
      }
      ts.forEachChild(node, visit);
    };
    visit(file);
  }

  function resolve(name: string, scope: Scope): ts.Node[] {
    const all = (declarations.get(name) ?? []).filter((node) => !scope.seen.has(node));
    const local = all.filter((node) => node.getSourceFile() === scope.file);
    return local.length ? local : all;
  }

  function enter(node: ts.Node, scope: Scope): Scope {
    return { file: node.getSourceFile(), seen: new Set([...scope.seen, node]) };
  }

  function returned(node: ts.Node): ts.Expression[] {
    if (ts.isArrowFunction(node) && !ts.isBlock(node.body)) return [node.body];
    const results: ts.Expression[] = [];
    const visit = (child: ts.Node) => {
      if (ts.isReturnStatement(child) && child.expression) results.push(child.expression);
      if (!ts.isFunctionLike(child)) ts.forEachChild(child, visit);
    };
    ts.forEachChild(node, visit);
    return results;
  }

  function classSets(node: ts.Node, scope: Scope): ClassSet[] {
    if (ts.isStringLiteralLike(node)) return [{ classes: node.text, when: {} }];
    if (ts.isJsxExpression(node) && node.expression) return classSets(node.expression, scope);
    if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isSatisfiesExpression(node))
      return classSets(node.expression, scope);
    if (ts.isTemplateExpression(node)) {
      return node.templateSpans.reduce(
        (sets, span) =>
          join(join(sets, classSets(span.expression, scope)), [{ classes: span.literal.text, when: {} }]),
        [{ classes: node.head.text, when: {} }],
      );
    }
    if (ts.isConditionalExpression(node)) {
      return [
        ...assume(classSets(node.whenTrue, scope), node.condition, true),
        ...assume(classSets(node.whenFalse, scope), node.condition, false),
      ];
    }
    if (ts.isBinaryExpression(node)) {
      if (node.operatorToken.kind === ts.SyntaxKind.PlusToken)
        return join(classSets(node.left, scope), classSets(node.right, scope));
      if (node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken)
        return [
          ...assume(classSets(node.right, scope), node.left, true),
          ...assume([{ classes: '', when: {} }], node.left, false),
        ];
      return [...classSets(node.left, scope), ...classSets(node.right, scope)];
    }
    if (ts.isIdentifier(node)) {
      const found = resolve(node.text, scope).flatMap((value) => classSets(value, enter(value, scope)));
      if (found.length) return found;
    }
    if (ts.isElementAccessExpression(node) && ts.isIdentifier(node.expression)) {
      const found = resolve(node.expression.text, scope).flatMap((value) =>
        ts.isObjectLiteralExpression(value)
          ? value.properties.flatMap((property) =>
              ts.isPropertyAssignment(property) ? classSets(property.initializer, enter(value, scope)) : [],
            )
          : [],
      );
      if (found.length) return found;
    }
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
      if (node.expression.text === 'cn') {
        return node.arguments.reduce(
          (sets, argument) => join(join(sets, [{ classes: ' ', when: {} }]), classSets(argument, scope)),
          [{ classes: '', when: {} }] as ClassSet[],
        );
      }
      const found = resolve(node.expression.text, scope).flatMap((value) =>
        ts.isFunctionDeclaration(value) || ts.isArrowFunction(value)
          ? returned(value).flatMap((result) => classSets(result, enter(value, scope)))
          : [],
      );
      if (found.length) return found;
    }
    return [{ classes: '', when: {} }];
  }

  const pairs = new Map<string, ColourPair>();
  function record({ text, backgrounds }: Omit<Context, 'when'>, node: ts.Node) {
    const file = node.getSourceFile();
    const { line } = file.getLineAndCharacterOfPosition(node.getStart());
    const key = text + ' on ' + backgrounds.join(' over ');
    if (!pairs.has(key)) pairs.set(key, { text, backgrounds, where: `${file.fileName}:${line + 1}` });
  }

  // Each interactive state changes only the colours that it names.
  function apply(context: Context, { classes, when }: ClassSet): Context[] {
    const merged = merge(context.when, when);
    if (!merged) return [];
    const states = new Map<string, { text: string[]; bg: string[] }>([['', { text: [], bg: [] }]]);
    for (const token of classes.split(/\s+/)) {
      const parts = token.split(/:(?![^[]*\])/);
      const match = parts.pop()!.match(colourToken);
      const variants = parts.filter((part) => !viewportVariant.test(part));
      if (!match || variants.some((part) => part.startsWith('disabled'))) continue;
      const colour = (match[2] === 'transparent' ? 'transparent' : (match[3] ?? '--color-' + match[2])) +
        (match[4] ? '/' + match[4] : '');
      const state = states.get(variants.join(':')) ?? { text: [], bg: [] };
      state[match[1] as 'text' | 'bg'].push(colour);
      states.set(variants.join(':'), state);
    }
    const base = states.get('')!;
    return [...states.values()].flatMap((state) => {
      const texts = state.text.length ? state.text : base.text.length ? base.text : [context.text];
      const grounds = state.bg.length ? state.bg : base.bg;
      return texts.flatMap((text) =>
        (grounds.length ? grounds : ['transparent']).map((ground) => ({
          text,
          backgrounds:
            ground === 'transparent'
              ? context.backgrounds
              : ground.includes('/')
                ? [ground, ...context.backgrounds]
                : [ground],
          when: merged,
        })),
      );
    });
  }

  function attribute(node: ts.JsxOpeningLikeElement, name: string) {
    return node.attributes.properties.find(
      (item): item is ts.JsxAttribute => ts.isJsxAttribute(item) && item.name.getText() === name,
    );
  }

  // A string that names both colours is a pair wherever it ends up.
  function recordOwn(classes: string, node: ts.Node) {
    const unset = 'unset';
    for (const surface of page) {
      const context = { text: unset, backgrounds: [...surface.backgrounds, unset], when: {} };
      for (const { text, backgrounds } of apply(context, { classes, when: {} })) {
        const named = backgrounds.filter((item) => item !== unset);
        if (text !== unset && (named.length !== 1 || backgrounds.length === 1))
          record({ text, backgrounds: named }, node);
      }
    }
  }

  function walk(node: ts.Node, contexts: Context[]) {
    if (ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node)) {
      const opening = ts.isJsxElement(node) ? node.openingElement : node;
      const hidden = attribute(opening, 'aria-hidden');
      if (hidden && !hidden.initializer?.getText().includes('false')) return;
      const value = attribute(opening, 'className')?.initializer;
      let inner = contexts;
      if (value) {
        const sets = classSets(value, { file: node.getSourceFile(), seen: new Set() });
        const unique = new Map<string, Context>();
        for (const context of contexts.flatMap((item) => sets.flatMap((set) => apply(item, set))))
          unique.set(JSON.stringify(context), context);
        inner = [...unique.values()];
        if (holdsText(node)) for (const context of inner) record(context, node);
      }
      ts.forEachChild(node, (child) => walk(child, inner));
      return;
    }
    // Class names that reach an element through a prop or an object field.
    if (ts.isStringLiteralLike(node)) recordOwn(node.text, node);
    if (ts.isObjectLiteralExpression(node)) {
      const values = node.properties.flatMap((property) =>
        ts.isPropertyAssignment(property) && ts.isStringLiteralLike(property.initializer)
          ? [property.initializer.text]
          : [],
      );
      const split = values.filter((value) => colourToken.test(value));
      if (split.length === 2) recordOwn(split.join(' '), node);
    }
    if (ts.isFunctionLike(node) && !ts.isArrowFunction(node)) {
      ts.forEachChild(node, (child) => walk(child, page));
      return;
    }
    ts.forEachChild(node, (child) => walk(child, contexts));
  }

  for (const file of files) walk(file, page);
  return [...pairs.values()];
}

export function readComponentSources(root: URL): Map<string, string> {
  return new Map(
    readdirSync(root, { recursive: true, encoding: 'utf8' })
      .filter((name) => /\.tsx?$/.test(name))
      .sort()
      .map((name) => [name, readFileSync(new URL(name, root), 'utf8')]),
  );
}
