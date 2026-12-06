def test_backup_not_next_to_config(app_client, tmp_path):
    """dnsmasq loads every file in /etc/dnsmasq.d, so the backup must live elsewhere."""
    from cascade import apply

    conf_dir = tmp_path / "dnsmasq.d"
    conf = conf_dir / "cascade.conf"
    legacy = conf_dir / "cascade.conf.prev"
    conf_dir.mkdir()
    legacy.write_text("old backup")

    assert apply._write(conf, "a\n")
    assert apply._write(conf, "b\n")
    assert not apply._write(conf, "b\n")
    assert sorted(p.name for p in conf_dir.iterdir()) == ["cascade.conf"]
    assert (tmp_path / "prev" / "cascade.conf.prev").read_text() == "a\n"

    apply._restore(conf)
    assert conf.read_text() == "a\n"
