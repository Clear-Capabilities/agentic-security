// Review M11, image parsing: a parsed archive does not hold every decompressed layer, and the per-layer view keeps COPIES of the small
// files only, so a layer's decompressed buffer can be freed once it has been read. The counters here are structural (which buffer an
// entry's bytes live in, whether a large file kept any bytes), never a clock or a heap reading.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseImageArchive } from '../../src/artifact/image-archive.js';
import { readLayers, mergeLayers, DEFAULT_KEEP_FILE_BYTES } from '../../src/artifact/filesystem.js';
import { analyzeLayerSecrets } from '../../src/artifact/layer-secrets.js';
import { buildImageInventory } from '../../src/artifact/inventory.js';
import { buildTar, buildDockerArchive } from '../helpers/build-tar-fixture.js';

const big = 'x'.repeat(DEFAULT_KEEP_FILE_BYTES + 10);

test('a small entry keeps a copy of its bytes, not a view into the layer; a file over the keep cap keeps none', () => {
  const tar = buildTar([{ name: 'etc/app.conf', content: 'token=abc' }, { name: 'opt/blob.bin', content: big }]);
  const rl = readLayers([{ index: 0, tar }]);
  const small = rl.layers[0].entries.find((e) => e.name === 'etc/app.conf');
  const large = rl.layers[0].entries.find((e) => e.name === 'opt/blob.bin');
  assert.equal(small.data.toString('utf8'), 'token=abc');
  assert.notEqual(small.data.buffer, tar.buffer, 'the bytes are not a view into the layer buffer');
  assert.equal(large.data, null);
  assert.equal(large.size, big.length, 'its metadata is kept');
  const merged = mergeLayers(rl);
  assert.equal(merged.files.has('opt/blob.bin'), true);
  assert.equal('opt/blob.bin' in merged.fileContents, false);
});

test('a consumer whose cap is above the keep cap says the file was not materialised, never reads it as empty', () => {
  const tar = buildTar([{ name: 'a.txt', content: 'hello world' }]);
  const rl = readLayers([{ index: 0, tar }], undefined, { keepFileBytes: 4 });
  const merged = mergeLayers(rl, { maxFileBytes: 1024, maxMaterializedTotalBytes: 1 << 20 });
  assert.equal('a.txt' in merged.fileContents, false);
  assert.equal(merged.materializationTruncated, true);
  const secrets = analyzeLayerSecrets({ readLayersResult: rl, deletedPaths: [], detectFn: () => [{ id: 'x' }], limits: { maxFileBytes: 1024 } });
  assert.equal(secrets.findings.length, 0);
  assert.equal(secrets.materializationSkipped.length, 1);
});

test('a parsed archive decompresses a layer only when it is read, and never through a copy or a serialisation', () => {
  const archive = buildDockerArchive({ config: {}, layers: [{ files: [{ name: 'a.txt', content: 'one' }] }, { files: [{ name: 'b.txt', content: 'two' }] }] });
  const img = parseImageArchive(archive);
  assert.equal(img.layers.length, 2);
  for (const l of img.layers) {
    assert.equal(Object.keys(l).includes('tar'), false, 'not enumerable');
    assert.equal(JSON.stringify(l).includes('"tar"'), false);
    assert.ok(Buffer.isBuffer(l.tar));
  }
  const built = buildImageInventory(archive, { manifestParser: () => [] });
  assert.deepEqual(Object.keys(built.mergedFilesystem.fileContents).sort(), ['a.txt', 'b.txt']);
});
