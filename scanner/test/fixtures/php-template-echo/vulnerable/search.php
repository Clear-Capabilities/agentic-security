<form>
  <input name="search" value="<?= get('search') ?>">
  <input name="page" value="<?= $_GET['page'] ?>">
  <p>{!! request('q') !!}</p>
  <p><?= $request->input('title') ?></p>
</form>
