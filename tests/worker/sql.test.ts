import { describe, expect, test } from 'vitest';
import QUERIES from '../../worker/queries';

describe('queries', () => {
  function getFirstQueryLine(query: string): string {
    const lines = query.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (
        !line ||
        line.startsWith('//') ||
        line.startsWith('/*') ||
        line.startsWith('*')
      ) {
        continue;
      }

      return line;
    }

    return lines[0];
  }

  test.each(Object.keys(QUERIES))(
    '%s should be prefixed with table creation',
    (queryName: string) => {
      const query = QUERIES[queryName];
      const expectedTableName = queryName.split('_')[0].toLowerCase();

      // Make sure the table creation happens first.
      expect(getFirstQueryLine(query)).toBe(
        `CREATE TABLE IF NOT EXISTS ${expectedTableName}(`,
      );

      // Check all table creations, to make sure it's not duplicated.
      const tableNames = Array.from(
        query.matchAll(/CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+(\w+)/g),
      ).map(([, tableName]) => tableName);
      expect(tableNames).toEqual([expectedTableName]);
    },
  );

  test('Should replace envvars', () => {
    expect(QUERIES.CHALLENGES_INSERT).contains(
      `INTEGER DEFAULT((unixepoch('subsec') * 1000) + (300 * 1000))`,
    );
  });
});
