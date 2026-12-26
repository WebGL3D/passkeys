import babel from '@rolldown/plugin-babel';
import react, { reactCompilerPreset } from '@vitejs/plugin-react';
import { readFile } from 'fs/promises';
import { basename } from 'path';
import { defineConfig } from 'vite';

const sqlTableFileName = 'table.sql';
async function readCleanSql(filePath: string): Promise<string> {
  const sql = await readFile(filePath, 'utf-8');
  return sql.replace(/`/g, '\\`').trim();
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [
    react(),
    babel({ presets: [reactCompilerPreset()] }),
    {
      // Allows the build to import a SQL query, with table prefixed.
      name: 'sql-loader',
      enforce: 'pre',
      async load(filePath) {
        if (!filePath.endsWith('.sql')) {
          return null;
        }

        const fileName = basename(filePath);
        const querySql = await readCleanSql(filePath);

        if (fileName === sqlTableFileName) {
          return {
            code: `export default \`${querySql}\`;`,
            map: null,
          };
        }

        const tableSql = await readCleanSql(
          filePath.substring(0, filePath.length - fileName.length) +
            sqlTableFileName,
        );
        return {
          code: `export default \`${tableSql}\n\n${querySql}\`;`,
          map: null,
        };
      },
    },
  ],
});
