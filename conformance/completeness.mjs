// Count attempts independently of their verdict, including failed checks.
export function completenessErrors(expected, results) {
  const counts = new Map(expected.map((name) => [name, 0]));
  const errors = [];
  for (const { test } of results) {
    if (!counts.has(test)) {
      errors.push(`unexpected: ${test}`);
    } else {
      counts.set(test, counts.get(test) + 1);
    }
  }
  for (const [name, count] of counts) {
    if (count === 0) errors.push(`missing: ${name}`);
    if (count > 1) errors.push(`duplicated: ${name} (${count} times)`);
  }
  return errors;
}
