def _rename_file(self, path: Path):
        try:
            tmp = path.with_suffix(path.suffix + ".tmp")
            path.rename(tmp)
            time.sleep(0.05)  # Increased window to 50ms to ensure overlap
            tmp.rename(path)
        except OSError:
            pass