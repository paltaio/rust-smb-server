//! Records written by smb-server 0.12.2 (a31e768).

use super::Record;

pub(in crate::s3) const CLEAN: &[u8] = b"smb-s3-record 1
kind entry
id 0123456789abcdef0123456789abcdef
type file
path doc.txt
key doc.txt
remote 1
times 1 2 3 4
attributes 21
generation 7
failed 0
pending-meta 0
pending-marker 0
base-key doc.txt
base-etag %22abc-1%22
base-size 1234
base-modified 1600000000000000200
base-user mtime 1700000000.5
base-user note a%20b%2Bc%25d%C3%A9%0A
base-system content-type text%2Fplain%3B%20charset%3Dutf-8
base-system expires Wed%2C%2021%20Oct%202037%2007%3A28%3A00%20GMT
base-system storage-class STANDARD_IA
end
";

const DIRTY: &[u8] = b"smb-s3-record 1
kind entry
id 0123456789abcdef0123456789abcdef
type file
path doc.txt
key doc.txt
remote 1
local 100
present 0-10,20-30,90-100
times 1 2 3 4
attributes 21
generation 7
failed 0
pending-meta 0
pending-marker 0
base-key doc.txt
base-etag %22abc-1%22
base-size 1234
base-modified 1600000000000000200
base-user mtime 1700000000.5
base-user note a%20b%2Bc%25d%C3%A9%0A
base-system content-type text%2Fplain%3B%20charset%3Dutf-8
base-system expires Wed%2C%2021%20Oct%202037%2007%3A28%3A00%20GMT
base-system storage-class STANDARD_IA
end
";

const UPLOAD: &[u8] = b"smb-s3-record 1
kind entry
id 0123456789abcdef0123456789abcdef
type file
path doc.txt
key doc.txt
remote 1
local 100
present 0-10,20-30,90-100
times 1 2 3 4
attributes 21
generation 7
upload part%20id%2F1
upload-key doc.txt
failed 0
pending-meta 0
pending-marker 0
base-key doc.txt
base-etag %22abc-1%22
base-size 1234
base-modified 1600000000000000200
base-user mtime 1700000000.5
base-user note a%20b%2Bc%25d%C3%A9%0A
base-system content-type text%2Fplain%3B%20charset%3Dutf-8
base-system expires Wed%2C%2021%20Oct%202037%2007%3A28%3A00%20GMT
base-system storage-class STANDARD_IA
end
";

const MARKER: &[u8] = b"smb-s3-record 1
kind entry
id fedcba9876543210fedcba9876543210
type dir
path folder
key folder
remote 0
times 1 2 3 4
attributes 10
generation 7
failed 0
pending-meta 0
pending-marker 1
end
";

const TOMBSTONE: &[u8] = b"smb-s3-record 1
kind tombstone
id fedcba9876543210fedcba9876543210
key old%20name
key old/
end
";

const BATCH: &[u8] = b"smb-s3-record 1
kind batch
id 0123456789abcdef0123456789abcdef
member smb-s3-record%201%0Akind%20entry%0Aid%20fedcba9876543210fedcba9876543210%0Atype%20dir%0Apath%20folder%0Akey%20folder%0Aremote%200%0Atimes%201%202%203%204%0Aattributes%2010%0Ageneration%207%0Afailed%200%0Apending-meta%200%0Apending-marker%201%0Aend%0A
end
";

#[test]
fn cache_records_from_0_12_2_round_trip_byte_for_byte() {
    for bytes in [CLEAN, DIRTY, UPLOAD, MARKER, TOMBSTONE, BATCH] {
        let record = Record::decode(bytes).unwrap();
        assert_eq!(record.encode().as_bytes(), bytes);
    }
}
