// Is this file a database seed script: development tooling that fills a database with sample rows?
//
// Two facts are required, one from the path and one from the code, because either alone is wrong. The path says "seed"
// (`seed.ts`, `large-team-seed.ts`, `prisma/seed/`, `scripts/seeds/`), and the code writes rows through a data layer or a
// sample-data generator. A wallet's `seed/` directory (seed phrases) has the path and not the writes, so it is NOT a seed
// script, and a random value there is still judged. Used by the weak-randomness and logged-personal-data rules: a sample
// value picked at random, or a demo account printed for the developer, is not token issuance and not a user's data.
const SEED_PATH = /(?:^|\/)(?:seeds?|seeders?)\/|(?:^|\/)(?:[^/]*[.\-_])?seeds?(?:[.\-_]data)?\.[cm]?[jt]sx?$|(?:^|\/)(?:[^/]*_)?seeds?\.(?:py|rb)$/i;
const WRITES_ROWS = /\b(?:prisma|faker|knex|sequelize|typeorm|mongoose|drizzle)\b|\.(?:createMany|insertMany|bulkCreate|bulkInsert|upsert|bulk_create)\s*\(|\b(?:INSERT\s+INTO|objects\.create|session\.add|db\.insert)\b/;

export function isSeedDataScript(file, content) {
  const p = String(file || '').replace(/\\/g, '/');
  if (!SEED_PATH.test(p)) return false;
  return typeof content === 'string' && WRITES_ROWS.test(content);
}
