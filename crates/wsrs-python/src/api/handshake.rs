//! The opening handshake functions and the permessage-deflate classes.

use super::{Int, InvalidRequest, InvalidResponse, repr_fields, text_or_buffer, value_error};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use pyo3::types::{PyBool, PyList, PyTuple};
use wsrs as core;

#[pyclass(name = "Deflate", module = "wsrs", frozen, eq)]
#[derive(PartialEq)]
pub(super) struct PyDeflate(core::Deflate);

#[pymethods]
impl PyDeflate {
    #[new]
    #[pyo3(signature = (
        *,
        server_max_window_bits = None,
        client_max_window_bits = None,
        server_no_context_takeover = false,
        client_no_context_takeover = false,
        level = Int(6),
    ),
    text_signature = "(*, server_max_window_bits=None, client_max_window_bits=None, server_no_context_takeover=False, client_no_context_takeover=False, level=6)")]
    fn new(
        server_max_window_bits: Option<Int<u8>>,
        client_max_window_bits: Option<Int<u8>>,
        server_no_context_takeover: bool,
        client_no_context_takeover: bool,
        level: Int<u32>,
    ) -> PyResult<Self> {
        core::Deflate::default()
            .with_server_no_context_takeover(server_no_context_takeover)
            .with_client_no_context_takeover(client_no_context_takeover)
            .with_server_max_window_bits(server_max_window_bits.map(|bits| bits.0))
            .and_then(|value| {
                value.with_client_max_window_bits(client_max_window_bits.map(|bits| bits.0))
            })
            .and_then(|value| value.with_level(level.0))
            .map(Self)
            .map_err(value_error)
    }
}

#[pyclass(name = "DeflateParams", module = "wsrs", frozen, eq)]
#[derive(PartialEq)]
pub(super) struct PyDeflateParams(pub(super) core::DeflateParams);

#[pymethods]
impl PyDeflateParams {
    #[new]
    #[pyo3(signature = (
        *,
        server_max_window_bits = Int(15),
        client_max_window_bits = Int(15),
        server_no_context_takeover = false,
        client_no_context_takeover = false,
        level = Int(6),
    ),
    text_signature = "(*, server_max_window_bits=15, client_max_window_bits=15, server_no_context_takeover=False, client_no_context_takeover=False, level=6)")]
    fn new(
        server_max_window_bits: Int<u8>,
        client_max_window_bits: Int<u8>,
        server_no_context_takeover: bool,
        client_no_context_takeover: bool,
        level: Int<u32>,
    ) -> PyResult<Self> {
        core::DeflateParams::default()
            .with_server_no_context_takeover(server_no_context_takeover)
            .with_client_no_context_takeover(client_no_context_takeover)
            .with_server_max_window_bits(server_max_window_bits.0)
            .and_then(|value| value.with_client_max_window_bits(client_max_window_bits.0))
            .and_then(|value| value.with_level(level.0))
            .map(Self)
            .map_err(value_error)
    }

    #[getter]
    fn server_max_window_bits(&self) -> u8 {
        self.0.server_max_window_bits()
    }
    #[getter]
    fn client_max_window_bits(&self) -> u8 {
        self.0.client_max_window_bits()
    }
    #[getter]
    fn server_no_context_takeover(&self) -> bool {
        self.0.server_no_context_takeover()
    }
    #[getter]
    fn client_no_context_takeover(&self) -> bool {
        self.0.client_no_context_takeover()
    }
    #[getter]
    fn level(&self) -> u8 {
        self.0.level()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let bits = |bits: u8| bits.into_pyobject(py);
        repr_fields(
            "DeflateParams",
            &[
                (
                    "server_max_window_bits",
                    bits(self.0.server_max_window_bits())?.as_any(),
                ),
                (
                    "client_max_window_bits",
                    bits(self.0.client_max_window_bits())?.as_any(),
                ),
                (
                    "server_no_context_takeover",
                    PyBool::new(py, self.0.server_no_context_takeover()).as_any(),
                ),
                (
                    "client_no_context_takeover",
                    PyBool::new(py, self.0.client_no_context_takeover()).as_any(),
                ),
                ("level", bits(self.0.level())?.as_any()),
            ],
        )
    }
}

#[pyclass(name = "Accepted", module = "wsrs", frozen)]
struct PyAccepted {
    headers: Vec<core::Header>,
    #[pyo3(get)]
    subprotocol: Option<String>,
    #[pyo3(get)]
    deflate: Option<Py<PyDeflateParams>>,
}

impl PyAccepted {
    fn from_core(py: Python<'_>, accepted: core::Accepted) -> PyResult<Self> {
        Ok(Self {
            headers: accepted.headers,
            subprotocol: accepted.subprotocol,
            deflate: accepted
                .deflate
                .map(|params| Py::new(py, PyDeflateParams(params)))
                .transpose()?,
        })
    }
}

#[pymethods]
impl PyAccepted {
    /// A new list on each access, so a caller may edit what it sends.
    #[getter]
    fn headers<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        py_headers(py, &self.headers)
    }

    fn __repr__(slf: &Bound<'_, Self>) -> PyResult<String> {
        repr_fields(
            "Accepted",
            &[
                ("headers", &slf.getattr("headers")?),
                ("subprotocol", &slf.getattr("subprotocol")?),
                ("deflate", &slf.getattr("deflate")?),
            ],
        )
    }
}

#[pyclass(name = "ClientOffer", module = "wsrs", frozen)]
struct PyClientOffer(core::ClientOffer);

#[pymethods]
impl PyClientOffer {
    /// A new list on each access, so a caller may edit what it sends.
    #[getter]
    fn headers<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        py_headers(py, self.0.headers())
    }

    fn verify(&self, status: Int<u16>, headers: &Bound<'_, PyAny>) -> PyResult<PyAccepted> {
        let accepted = self
            .0
            .verify(status.0, &extract_headers(headers)?)
            .map_err(|error| InvalidResponse::new_err(error.reason))?;
        PyAccepted::from_core(headers.py(), accepted)
    }
}

fn py_headers<'py>(py: Python<'py>, headers: &[core::Header]) -> PyResult<Bound<'py, PyList>> {
    let pairs = headers.iter().map(|(name, value)| {
        (
            PyBytes::new(py, name.as_bytes()),
            PyBytes::new(py, value.as_bytes()),
        )
    });
    PyList::new(py, pairs)
}

fn extract_headers(headers: &Bound<'_, PyAny>) -> PyResult<Vec<(Vec<u8>, Vec<u8>)>> {
    headers
        .try_iter()?
        .map(|header| {
            let header = header?;
            let header = header.cast::<PyTuple>()?;
            if header.len() != 2 {
                return Err(PyValueError::new_err("a header is a (name, value) pair"));
            }
            Ok((
                text_or_buffer(&header.get_item(0)?)?,
                text_or_buffer(&header.get_item(1)?)?,
            ))
        })
        .collect()
}

fn options(
    extended_connect: bool,
    subprotocols: Vec<String>,
    deflate: Option<&Bound<'_, PyDeflate>>,
) -> core::HandshakeOptions {
    let mut options = core::HandshakeOptions::default();
    options.extended_connect = extended_connect;
    options.subprotocols = subprotocols;
    options.deflate = deflate.map(|deflate| deflate.get().0.clone());
    options
}

#[pyfunction]
#[pyo3(
    signature = (headers, *, extended_connect = false, subprotocols = Vec::new(), deflate = None),
    text_signature = "(headers, *, extended_connect=False, subprotocols=(), deflate=None)"
)]
fn server_handshake(
    headers: &Bound<'_, PyAny>,
    extended_connect: bool,
    subprotocols: Vec<String>,
    deflate: Option<&Bound<'_, PyDeflate>>,
) -> PyResult<PyAccepted> {
    let py = headers.py();
    let options = options(extended_connect, subprotocols, deflate);
    match core::server_handshake(&extract_headers(headers)?, &options) {
        Ok(accepted) => PyAccepted::from_core(py, accepted),
        Err(error) => {
            let exception = InvalidRequest::new_err(error.reason);
            let value = exception.value(py);
            value.setattr("status", error.status)?;
            value.setattr("headers", py_headers(py, &error.headers)?)?;
            Err(exception)
        }
    }
}

#[pyfunction]
#[pyo3(
    signature = (*, extended_connect = false, subprotocols = Vec::new(), deflate = None),
    text_signature = "(*, extended_connect=False, subprotocols=(), deflate=None)"
)]
fn client_handshake(
    extended_connect: bool,
    subprotocols: Vec<String>,
    deflate: Option<&Bound<'_, PyDeflate>>,
) -> PyResult<PyClientOffer> {
    core::client_handshake(&options(extended_connect, subprotocols, deflate))
        .map(PyClientOffer)
        .map_err(value_error)
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<PyDeflate>()?;
    module.add_class::<PyDeflateParams>()?;
    module.add_class::<PyAccepted>()?;
    module.add_class::<PyClientOffer>()?;
    module.add_function(wrap_pyfunction!(server_handshake, module)?)?;
    module.add_function(wrap_pyfunction!(client_handshake, module)?)
}
