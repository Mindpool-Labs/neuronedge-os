use serde::{Deserialize, Serialize};
use std::io::{self, ErrorKind::InvalidData, Read, Write};

/// Maximum raw bytes per local observation.
pub const MAX_SENSOR_FRAME_BYTES: usize = 65_536;

/// Sensor source selected by the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum SensorModality {
    /// Camera image.
    VisionFrame,
    /// PCM samples.
    AudioChunk,
    /// Range samples.
    LidarScan,
    /// Infrared image.
    ThermalFrame,
    /// Instrument reading.
    TelemetrySample,
}
/// Closed set of advisory results.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorAlertClass {
    /// No alert.
    Nominal,
    /// Object inside a protected zone.
    ZoneIntrusion,
    /// Heat limit reached.
    ThermalThreshold,
    /// Unexpected sound.
    AcousticAnomaly,
    /// Invalid sensor reading.
    SensorFault,
    /// Acquisition stopped.
    IngestHalted,
}
/// Advisory priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorSeverity {
    /// Routine observation.
    Info,
    /// Requires attention.
    Warning,
    /// Immediate attention.
    Critical,
}

// Serde also accepts an externally tagged object for a unit variant.
// Both protocols require a single JSON string for every enum.
fn enum_name<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    use serde::de::IntoDeserializer;
    T::deserialize(String::deserialize(input)?.into_deserializer())
}

/// Only this host record may cross the wire. Fields are in canonical key order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorObservationEventV1 {
    /// Validated advisory result.
    #[serde(deserialize_with = "enum_name")]
    pub alert_class: SensorAlertClass,
    /// Confidence in basis points.
    pub confidence_bps: u16,
    /// Local sequence number.
    pub frame_seq: u64,
    /// Local sensor type.
    #[serde(deserialize_with = "enum_name")]
    pub modality: SensorModality,
    /// Host timestamp in milliseconds.
    pub recorded_at_ms: u64,
    /// Protocol version, always one.
    pub schema_version: u8,
    /// Validated priority.
    #[serde(deserialize_with = "enum_name")]
    pub severity: SensorSeverity,
    /// Host zone.
    pub zone_id: u16,
}
impl SensorObservationEventV1 {
    /// Reject unsupported versions and invalid confidence.
    pub fn validate(&self) -> io::Result<()> {
        if self.schema_version != 1 || self.confidence_bps > 10000 {
            return Err(InvalidData.into());
        }
        Ok(())
    }
    /// Canonical compact UTF-8 JSON.
    pub fn canonical_bytes(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        Ok(serde_json::to_vec(self)?)
    }
}
/// Local input. Raw data cannot be serialized as an observation.
pub struct LocalSensorFrame {
    /// Sensor type.
    pub modality: SensorModality,
    /// Local zone.
    pub zone_id: u16,
    /// Host sequence.
    pub frame_seq: u64,
    /// Host acquisition time.
    pub captured_at_ms: u64,
    payload: Vec<u8>,
}
impl std::fmt::Debug for LocalSensorFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSensorFrame")
            .field("length", &self.payload.len())
            .finish_non_exhaustive()
    }
}
impl LocalSensorFrame {
    /// Check the payload before any worker can start.
    pub fn new(
        modality: SensorModality,
        zone_id: u16,
        frame_seq: u64,
        captured_at_ms: u64,
        payload: Vec<u8>,
    ) -> io::Result<Self> {
        if payload.is_empty() || payload.len() > MAX_SENSOR_FRAME_BYTES {
            return Err(InvalidData.into());
        }
        Ok(Self {
            modality,
            zone_id,
            frame_seq,
            captured_at_ms,
            payload,
        })
    }
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn send(&self, mut out: impl Write, nonce: u64) -> io::Result<()> {
        // Only the modality, length and host nonce precede the bounded body. Keep host metadata private.
        out.write_all(&[self.modality as u8])?;
        out.write_all(&(self.payload.len() as u32).to_be_bytes())?;
        out.write_all(&nonce.to_be_bytes())?;
        out.write_all(&self.payload)?;
        out.flush()
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reply {
    pub nonce: u64,
    #[serde(deserialize_with = "enum_name")]
    pub alert_class: SensorAlertClass,
    #[serde(deserialize_with = "enum_name")]
    pub severity: SensorSeverity,
    pub confidence_bps: u16,
}
#[cfg(any(test, target_os = "linux"))]
impl Reply {
    pub(crate) fn parse(bytes: &[u8], nonce: u64) -> io::Result<Self> {
        use SensorAlertClass::*;
        use SensorSeverity::*;
        let reply: Self = serde_json::from_slice(bytes).map_err(|_| InvalidData)?;
        if reply.nonce != nonce
            || !matches!(reply.confidence_bps, 0 | 2500 | 5000 | 7500 | 10000)
            || !matches!(
                (reply.alert_class, reply.severity),
                (Nominal, Info)
                    | (
                        ZoneIntrusion | ThermalThreshold | AcousticAnomaly | SensorFault,
                        Warning | Critical
                    )
            )
        {
            return Err(InvalidData.into());
        }
        Ok(reply)
    }
}
/// Run the bounded pipe protocol after the caller installs confinement.
pub fn serve(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    use SensorModality::*;
    let mut payload = vec![0; MAX_SENSOR_FRAME_BYTES];
    let mut tag = [0];
    while input.read(&mut tag)? != 0 {
        let modality = *[
            VisionFrame,
            AudioChunk,
            LidarScan,
            ThermalFrame,
            TelemetrySample,
        ]
        .get(tag[0] as usize)
        .ok_or(InvalidData)?;
        let mut len = [0; 4];
        input.read_exact(&mut len)?;
        let data = payload
            .get_mut(..u32::from_be_bytes(len) as usize)
            .filter(|v| !v.is_empty())
            .ok_or(InvalidData)?;
        let mut token = [0; 8];
        input.read_exact(&mut token)?;
        let nonce = u64::from_be_bytes(token);
        input.read_exact(data)?;
        // Local quality check only. No claim of object detection.
        let fault = match modality {
            AudioChunk => data.len() % 2 != 0,
            _ => data.iter().all(|&b| b == 0),
        };
        let reply = if fault {
            Reply {
                nonce,
                alert_class: SensorAlertClass::SensorFault,
                severity: SensorSeverity::Warning,
                confidence_bps: 10000,
            }
        } else {
            Reply {
                nonce,
                alert_class: SensorAlertClass::Nominal,
                severity: SensorSeverity::Info,
                confidence_bps: 0,
            }
        };
        let mut bytes = serde_json::to_vec(&reply)?;
        bytes.push(b'\n');
        if bytes.len() > 256 {
            return Err(InvalidData.into());
        }
        output.write_all(&bytes)?;
        output.flush()?;
    }
    Ok(())
}
#[test]
fn portable_protocol_framing() -> io::Result<()> {
    use SensorModality::*;
    for n in [0, 65537] {
        assert!(LocalSensorFrame::new(VisionFrame, 1, 1, 0, vec![1; n]).is_err());
    }
    for bad in [
        &[0, 0, 1, 0, 1][..],
        &[0, 0, 0, 0, 0],
        &[5, 0, 0, 0, 1, 2],
        &[0, 0, 0, 0, 2, 1],
    ] {
        assert!(serve(bad, io::sink()).is_err());
    }
    let mut input = vec![];
    LocalSensorFrame::new(AudioChunk, 2, 3, 4, vec![0; 65536])?.send(&mut input, 1)?;
    let mut out = vec![];
    serve(input.as_slice(), &mut out)?;
    assert!(out.len() <= 256 && out.ends_with(b"\n"));
    assert!(Reply::parse(&out, 2).is_err());
    assert_eq!(
        Reply::parse(&out, 1)?.alert_class,
        SensorAlertClass::Nominal
    );
    Ok(())
}

#[test]
fn portable_protocol_reply_and_ring() -> io::Result<()> {
    let mut ring = crate::DisposableTelemetryRing::new(2)?;
    for (seq, bps) in [0, 2500, 5000, 7500, 10000].into_iter().enumerate() {
        let bytes = serde_json::to_vec(
            &serde_json::json!({"nonce":seq,"alert_class":"sensor_fault","severity":"critical","confidence_bps":bps}),
        )?;
        let reply = Reply::parse(&bytes, seq as u64)?;
        let event = SensorObservationEventV1 {
            schema_version: 1,
            frame_seq: seq as u64,
            modality: SensorModality::VisionFrame,
            zone_id: 0,
            recorded_at_ms: 0,
            alert_class: reply.alert_class,
            severity: reply.severity,
            confidence_bps: reply.confidence_bps,
        };
        assert_eq!(
            serde_json::from_slice::<SensorObservationEventV1>(&event.canonical_bytes()?)?,
            event
        );
        ring.push(event);
    }
    assert_eq!(
        ring.entries()
            .iter()
            .map(|e| e.frame_seq)
            .collect::<Vec<_>>(),
        [3, 4]
    );
    for raw in [
        br#"{"nonce":1,"nonce":1,"alert_class":"nominal","severity":"info","confidence_bps":0}"#
            .as_slice(),
        br#"{"nonce":1,"alert_class":"nominal","severity":"critical","confidence_bps":0}"#,
        br#"{"nonce":1,"alert_class":"ingest_halted","severity":"critical","confidence_bps":0}"#,
        br#"{"nonce":1,"alert_class":"thermal_threshold","severity":"info","confidence_bps":0}"#,
        br#"{"nonce":1,"alert_class":"nominal","severity":"info","confidence_bps":1}"#,
        &[0xff],
    ] {
        assert!(Reply::parse(raw, 1).is_err());
    }
    Ok(())
}
