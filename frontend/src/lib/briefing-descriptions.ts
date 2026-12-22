import type { ClaimAttributionEntry } from './api-contracts';

// These comparisons can select a source quotation only. They never warrant
// displaying the summary or counting the excerpt as a reported observation.
function channelLocation(claim: string, source: string) {
  const location = claim.match(/^([\w -]+) logs (?:stored|located) (?:in|at) ([\w \\-]+)$/);
  if (!location) return false;
  const [, subject, path] = location;
  if (!source.endsWith(path)) return false;
  const file = source
    .slice(0, -path.length)
    .match(/^(?:The )?(.+) (?:can be found|(?:is|are) (?:stored|located)) (?:in|at) $/)?.[1];
  if (!file) return false;
  // The path alone cannot identify the file. Accept a generic logging
  // file or an explicit match, never another named log in the same channel.
  const generic =
    /^(?:logs?|log file|(?:data )?file (?:that logs|logging) (?:information|activity|events|data))$/i;
  if (!generic.test(file) && file !== subject + ' log' && file !== subject + ' logs') return false;
  // Require whole adjacent channel segments. Fold only the component's
  // initial in prose, never a character of the actual channel path.
  const segments = path.split('\\');
  return segments.some((product, i) => {
    const component = segments[i + 1];
    if (!product || !component) return false;
    const lower = component.replace(/^[A-Z](?=[a-z]+$)/, (c) => c.toLowerCase());
    return subject === product + ' ' + component || subject === product + ' ' + lower;
  });
}

// A comma-separated list can end in an exception instead of a field.
// Omit only identifiers and familiar telemetry labels, never arbitrary prose.
const fieldNouns = new Set(
  (
    'account action actor address application bytes code count database date destination device ' +
    'domain duration event file host id identity location message method name origin owner path ' +
    'policy port process protocol region request resource response result role score service ' +
    'session size source status tenant time timestamp type url user value'
  ).split(' '),
);
const fieldModifiers = new Set(
  (
    'app applied client cloud download initiating inspection network parent risk server threat ' +
    'upload API DNS HTTP HTTPS IP SQL TCP TLS UDP URI URL'
  ).split(' '),
);

function fieldLabel(name: string) {
  if (/^[A-Za-z]+(?:_[A-Za-z]+)+$/.test(name)) return true;
  const words = name.split(' ');
  const field = words.pop()!;
  return (
    fieldNouns.has(field.toLowerCase()) &&
    words.length < 5 &&
    words.every((word) => fieldNouns.has(word.toLowerCase()) || fieldModifiers.has(word))
  );
}

function eventCatalog(claim: string, source: string) {
  const [label, fields, extra] = source.split(': ');
  if (extra !== undefined || !fields) return false;
  const names = fields.split(', ');
  if (names.length < 2 || !names.every(fieldLabel)) return false;
  const event = label.match(/^(\w+) ([A-Za-z]+)-level events for (?:every|each) ([\w -]+)$/);
  if (!event) return false;
  const [, name, level, scope] = event;
  const plural = scope.replace(/([a-z])(?= (?:through|via|from|to|on|in) )/, '$1s');
  return (
    plural !== scope && claim === name + ' ' + level.toLowerCase() + '-level events for ' + plural
  );
}

function schemaExamples(claim: string, source: string) {
  const [subject, list, extra] = claim.split(' record ');
  if (!subject.endsWith(' logs') || !list || extra !== undefined || /\d/.test(source)) return false;
  const examples = list.split(' and ');
  const clauses = source.split(', and ');
  if (examples.length !== clauses.length || clauses.length < 2) return false;
  // A short log name can locate a schema, but cannot establish the vendor.
  const first = clauses[0].match(
    /^(?:(?:[\w-]+ ){1,4}(?:appears|shows up)|Records|Entries|Rows|Events) in ([\w -]+ logs) (?:as (?:a|an) (?:successful |failed )?[\w-]+ with|carry|include|contain) /,
  );
  if (!first || (subject !== first[1] && subject.replace(/^[A-Z][A-Za-z]+ /, '') !== first[1]))
    return false;
  // Each later binding needs a positive verb and a continuation of the
  // same record stream. Merely ending in "Field = value" isn't enough.
  const continuation =
    /^(?:later |subsequent )?(?:entries|records|rows|responses|events|(?:token )?refreshes)(?: from that session)? (?:carry|include|contain) /;
  return clauses.every((clause, i) => {
    const prefix = i === 0 ? first[0] : clause.match(continuation)?.[0];
    if (!prefix) return false;
    const binding = clause.slice(prefix.length).match(/^([A-Z]\w+) (?:set to|=) ([\w -]+)$/);
    if (!binding) return false;
    const [, key, value] = binding;
    const field = key
      .replace(/^Original(?=[A-Z])/, '')
      .replace(/([a-z])([A-Z])/g, '$1 $2')
      .toLowerCase();
    return [field + 's', field + ' types'].some(
      (name) => examples[i] === name + ' such as ' + value,
    );
  });
}

function traffic(text: string) {
  const activity = text.match(
    /^(?:[Aa] single (\w+) (?:sending|generating) a high volume of |[Hh]igh-volume )(requests (?:across|to) [\w -]+) (?:in|within) a (\d+-(?:second|minute|hour)) window with (.+)$/,
  );
  if (!activity) return;
  const [, actor, scope, duration, outcomes] = activity;
  return { actor, scope, duration, outcomes };
}

function requestPattern(claim: string, source: string) {
  const signal = source.match(/^(.+), (?:which is typical of|suggesting) ([\w -]+)$/);
  const summary = claim.match(/^(.+?),? (?:indicating|suggesting) ([\w -]+)$/);
  if (!signal || !summary) return false;
  // A success can be restated as reaching a live target. Keep all other
  // relative clauses, which can limit the actor, time or applicability.
  const interpretation = signal[2].replace(
    / that (?:finds|reaches) (?:a|an) (?:live|working|active|valid) (?:endpoint|route|service|(?:(?:access|network|request|exploit) )?path)$/,
    '',
  );
  if (signal[2] !== summary[2] && interpretation !== summary[2]) return false;
  const original = traffic(signal[1]);
  const saved = traffic(summary[1]);
  if (!original || !saved || original.scope !== saved.scope || original.duration !== saved.duration)
    return false;
  if (saved.actor && original.actor !== saved.actor) return false;

  // A condensed HTTP pattern must retain both errors and successes. Do not
  // infer a success from a ceiling, zero threshold or another status class.
  const metric = original.outcomes.match(
    /^a (?:high|elevated) (?:4xx|5xx|4xx\/5xx) error (rate|ratio) and at least (?:one|[1-9]\d*) 2xx success(?:es)?$/,
  );
  if (signal[2] !== summary[2] && !metric) return false;
  if (saved.outcomes === original.outcomes) return true;
  const condensed = saved.outcomes.match(
    /^(?:high|elevated) error (rate|ratio)s and successful responses$/,
  );
  return !!metric && metric[1] === condensed?.[1];
}

export function sourceDescriptionReason(
  field: ClaimAttributionEntry['claim_class'],
  claim: string,
  source: string,
) {
  if (field === 'detection_indicator' && requestPattern(claim, source))
    return 'The passage describes a request pattern. It does not establish that the activity occurred.';
  if (field !== 'forensic_artifact') return;
  if (channelLocation(claim, source) || eventCatalog(claim, source))
    return 'The passage describes a log or event class. It does not establish that an event occurred.';
  if (schemaExamples(claim, source))
    return 'The passage describes field values. It does not establish an event, an added vendor name or that the fields appear together.';
}
