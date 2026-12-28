//! The rows of the Parquet files.
//!
//! The files are plain Parquet, readable by any tool (DuckDB, pandas). A
//! column the record API cannot leave empty holds `""` or `0` for none: the
//! derived reader takes no `Option` field.

use std::sync::Arc;

use bytes::Bytes;
use parquet::basic::Compression;
use parquet::file::metadata::KeyValue;
use parquet::file::properties::WriterProperties;
use parquet::file::reader::{FileReader, SerializedFileReader};
use parquet::file::writer::SerializedFileWriter;
use parquet::record::{RecordReader, RecordWriter};
use parquet_derive::{ParquetRecordReader, ParquetRecordWriter};

/// A row of a day file: the requests one client network made to one
/// repository, or to one URL outside them, on one day, as one instance
/// answered them.
#[derive(Debug, Clone, Default, PartialEq, Eq, ParquetRecordWriter, ParquetRecordReader)]
pub(crate) struct DayRow {
    /// The start of the day (UTC), in Unix seconds.
    pub day: i64,
    /// The repository the requests addressed; `""` for requests that
    /// addressed none (the web UI, the APIs, sign-in).
    pub repository: String,
    /// What the requests to no repository asked for
    /// ([`Area::as_str`](crate::Area::as_str)); `""` with a repository, and
    /// in the rows of a file written before Forge 2.3, which has no such
    /// column, nor the next two.
    pub area: String,
    /// The path of the URL the requests to no repository asked for, without
    /// anything secret; `other` past the day's bound, `""` with a repository.
    pub path: String,
    /// The status the requests to no repository were answered with; `0` with
    /// a repository.
    pub status: i64,
    /// The client network: the address, or an IPv6 address's /64; `""` with
    /// client addresses switched off, `other` past the day's bound.
    pub network: String,
    /// The address the network was located by: the IPv4 address, the first
    /// address of an IPv6 /64 (an IPv6 address is never kept whole); `""`
    /// with addresses off.
    pub address: String,
    /// The ISO 3166-1 code of the country the network is in; `internal` for
    /// an internal network ([`crate::geo::is_internal`]); `""` unknown.
    pub country: String,
    /// The autonomous system the network belongs to; 4294967295 for an
    /// internal network; `0` unknown.
    pub asn: i64,
    /// The organisation of the autonomous system; `""` unknown.
    pub as_org: String,
    pub requests: i64,
    /// Response body bytes sent.
    pub bytes: i64,
}

/// The columns of a day file written before Forge 2.3: the derived reader
/// refuses a file that lacks one of its columns.
#[derive(Debug, ParquetRecordReader)]
#[cfg_attr(test, derive(Clone, ParquetRecordWriter))]
struct DayRowWithoutArea {
    day: i64,
    repository: String,
    network: String,
    address: String,
    country: String,
    asn: i64,
    as_org: String,
    requests: i64,
    bytes: i64,
}

impl From<DayRowWithoutArea> for DayRow {
    fn from(row: DayRowWithoutArea) -> DayRow {
        let DayRowWithoutArea {
            day,
            repository,
            network,
            address,
            country,
            asn,
            as_org,
            requests,
            bytes,
        } = row;
        DayRow {
            day,
            repository,
            area: String::new(),
            path: String::new(),
            status: 0,
            network,
            address,
            country,
            asn,
            as_org,
            requests,
            bytes,
        }
    }
}

/// The Parquet key-value metadata of a day file that says how many of its
/// instance's minute files it holds ([`crate::layout`]): the ones numbered up
/// to it.
const MINUTES: &str = "forge.minutes";

/// A file read back.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DayFile {
    pub rows: Vec<DayRow>,
    /// The last minute file whose requests a day file holds; `0` in a minute
    /// file, and in a day file written before Forge wrote any.
    pub minutes: u32,
}

/// `rows` as a Parquet file, in one row group; the day file that holds the
/// minute files numbered up to `minutes`, when that is not `0`.
pub(crate) fn encode<T>(rows: &[T], minutes: u32) -> anyhow::Result<Vec<u8>>
where
    for<'a> &'a [T]: RecordWriter<T>,
{
    let schema = rows.schema()?;
    let props = WriterProperties::builder()
        .set_compression(Compression::SNAPPY)
        .set_created_by(format!("forge {}", env!("CARGO_PKG_VERSION")))
        .set_key_value_metadata(
            (minutes > 0).then(|| vec![KeyValue::new(MINUTES.to_string(), minutes.to_string())]),
        )
        .build();
    let mut writer = SerializedFileWriter::new(Vec::new(), schema, Arc::new(props))?;
    let mut group = writer.next_row_group()?;
    rows.write_to_row_group(&mut group)?;
    group.close()?;
    Ok(writer.into_inner()?)
}

/// The day or minute file `bytes`, whichever version of Forge wrote it.
pub(crate) fn decode(bytes: Bytes) -> anyhow::Result<DayFile> {
    let reader = SerializedFileReader::new(bytes)?;
    let metadata = reader.metadata().file_metadata();
    let minutes = metadata
        .key_value_metadata()
        .and_then(|pairs| pairs.iter().find(|pair| pair.key == MINUTES))
        .and_then(|pair| pair.value.as_deref())
        .map(str::parse)
        .transpose()?
        .unwrap_or(0);
    let columns = metadata.schema_descr();
    let rows = if columns.columns().iter().any(|c| c.name() == "area") {
        read_rows(&reader)?
    } else {
        let rows: Vec<DayRowWithoutArea> = read_rows(&reader)?;
        rows.into_iter().map(DayRow::from).collect()
    };
    Ok(DayFile { rows, minutes })
}

fn read_rows<T>(reader: &SerializedFileReader<Bytes>) -> anyhow::Result<Vec<T>>
where
    Vec<T>: RecordReader<T>,
{
    let mut rows = Vec::new();
    for i in 0..reader.num_row_groups() {
        let mut group = reader.get_row_group(i)?;
        let n = usize::try_from(group.metadata().num_rows()).unwrap_or(0);
        if n > 0 {
            rows.read_from_row_group(&mut *group, n)?;
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_round_trip_through_parquet() {
        let rows = vec![
            DayRow {
                day: 1_793_318_400,
                repository: "npm-proxy".into(),
                area: String::new(),
                path: String::new(),
                status: 0,
                network: "2001:db8::/64".into(),
                address: "2001:db8::7".into(),
                country: "DE".into(),
                asn: 64_500,
                as_org: "Example AS".into(),
                requests: 12,
                bytes: 3_400,
            },
            DayRow {
                area: "ui".into(),
                path: "/login".into(),
                status: 200,
                ..DayRow::default()
            },
        ];
        for minutes in [0, 60] {
            let file = decode(encode(&rows, minutes).unwrap().into()).unwrap();
            assert_eq!(file.rows, rows);
            assert_eq!(file.minutes, minutes);
        }
        let none = decode(encode::<DayRow>(&[], 0).unwrap().into()).unwrap();
        assert_eq!(none, DayFile::default());
    }

    #[test]
    fn files_written_before_the_areas_are_still_read() {
        let old = vec![DayRowWithoutArea {
            day: 1_793_318_400,
            repository: String::new(),
            network: "192.0.2.1".into(),
            address: "192.0.2.1".into(),
            country: "DE".into(),
            asn: 64_500,
            as_org: "Example AS".into(),
            requests: 12,
            bytes: 3_400,
        }];
        let DayFile { rows, minutes } = decode(encode(&old, 0).unwrap().into()).unwrap();
        assert_eq!(minutes, 0);
        assert_eq!(rows, vec![DayRow::from(old[0].clone())]);
        assert_eq!((rows[0].area.as_str(), rows[0].requests), ("", 12));
        assert_eq!(rows[0].as_org, "Example AS");
        let none = decode(encode::<DayRowWithoutArea>(&[], 0).unwrap().into()).unwrap();
        assert_eq!(none, DayFile::default());
    }
}
