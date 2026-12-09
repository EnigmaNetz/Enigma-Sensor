//go:build windows

package collect_logs

// ArchiveExt is the archive extension used on Windows.
const ArchiveExt = ".zip"

// writeArchiveDefault writes a zip archive containing the given on-disk entries
// and generated blobs. It returns the number of on-disk source files actually
// written into the archive; the generated blobs are not counted.
func writeArchiveDefault(outName string, entries []archiveEntry, blobs []archiveBlob) (int, error) {
	return writeZipArchive(outName, entries, blobs)
}
