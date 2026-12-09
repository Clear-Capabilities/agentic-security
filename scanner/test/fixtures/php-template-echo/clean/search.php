<form>
  <input name="search" value="<?= e(get('search')) ?>">
  <input name="page" value="<?= (int) $_GET['page'] ?>">
  <input name="q" value="<?= htmlspecialchars($_GET['q'], ENT_QUOTES) ?>">
  <p>{{ request('q') }}</p>
  <p><?= $item->get('name') ?> <?= Config::get('app.name') ?> <?= $this->input('title') ?></p>
  <p><?= esc_html($request->input('title')) ?></p>
</form>
