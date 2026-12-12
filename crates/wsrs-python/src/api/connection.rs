//! The `Connection` class and the iterator of its events.

use super::events::event_to_py;
use super::handshake::PyDeflateParams;
use super::{Int, STATE, local_error, with_buffer};
use pyo3::exceptions::{PyOverflowError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use wsrs as core;

#[pyclass(name = "Connection", module = "wsrs")]
pub(super) struct PyConnection(core::Connection);

/// A size limit argument: a non-negative int, or `None` for no limit.
struct Limit(Option<usize>);

impl<'py> FromPyObject<'_, 'py> for Limit {
    type Error = PyErr;

    fn extract(value: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        if value.is_none() {
            return Ok(Self(None));
        }
        // An int too big for usize is no limit in practice; one too small is
        // negative.
        match value.extract::<usize>() {
            Err(error) if error.is_instance_of::<PyOverflowError>(value.py()) => {
                if value.gt(0)? {
                    Ok(Self(None))
                } else {
                    Err(PyValueError::new_err("a size limit must be >= 0 or None"))
                }
            }
            result => result.map(|limit| Self(Some(limit))),
        }
    }
}

#[pymethods]
impl PyConnection {
    #[new]
    #[pyo3(signature = (
        role,
        *,
        deflate = None,
        max_message_size = Limit(core::Config::default().max_message_size),
        max_fragments = Limit(core::Config::default().max_fragments),
        partial_messages = false,
    ),
    text_signature = "(role, *, deflate=None, max_message_size=1048576, max_fragments=16384, partial_messages=False)")]
    fn new(
        role: &Bound<'_, PyAny>,
        deflate: Option<&Bound<'_, PyDeflateParams>>,
        max_message_size: Limit,
        max_fragments: Limit,
        partial_messages: bool,
    ) -> PyResult<Self> {
        let mut config = core::Config::default();
        config.deflate = deflate.map(|params| params.get().0.clone());
        config.max_message_size = max_message_size.0;
        config.max_fragments = max_fragments.0;
        config.partial_messages = partial_messages;
        Ok(Self(core::Connection::new(super::role(role)?, config)))
    }

    fn receive_data(&mut self, data: &Bound<'_, PyAny>) -> PyResult<()> {
        with_buffer(data, |data| self.0.receive_data(data))
    }

    fn receive_eof(&mut self) {
        self.0.receive_eof();
    }

    fn events(slf: Bound<'_, Self>) -> PyEventIterator {
        PyEventIterator(slf.unbind())
    }

    #[pyo3(signature = (data, *, fin = true))]
    fn send_text(&mut self, data: &str, fin: bool) -> PyResult<()> {
        let sent = if fin {
            self.0.send_text(data)
        } else {
            self.0.send_text_partial(data)
        };
        sent.map_err(local_error)
    }

    #[pyo3(signature = (data, *, fin = true))]
    fn send_binary(&mut self, data: &Bound<'_, PyAny>, fin: bool) -> PyResult<()> {
        with_buffer(data, |data| {
            if fin {
                self.0.send_binary(data)
            } else {
                self.0.send_binary_partial(data)
            }
        })?
        .map_err(local_error)
    }

    #[pyo3(signature = (data = None), text_signature = "($self, /, data=b'')")]
    fn send_ping(&mut self, data: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
        match data {
            Some(data) => with_buffer(data, |data| self.0.send_ping(data))?,
            None => self.0.send_ping(b""),
        }
        .map_err(local_error)
    }

    #[pyo3(signature = (data = None), text_signature = "($self, /, data=b'')")]
    fn send_pong(&mut self, data: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
        match data {
            Some(data) => with_buffer(data, |data| self.0.send_pong(data))?,
            None => self.0.send_pong(b""),
        }
        .map_err(local_error)
    }

    #[pyo3(signature = (code = Int(1000), reason = ""), text_signature = "($self, /, code=1000, reason='')")]
    fn close(&mut self, code: Int<u16>, reason: &str) -> PyResult<()> {
        self.0.close(code.0, reason).map_err(local_error)
    }

    fn data_to_send<'py>(&mut self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.data_to_send().as_slice())
    }

    #[getter]
    fn state(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        STATE.member(py, self.0.state())
    }
}

/// What `Connection.events()` returns: each step parses just enough input
/// for one event, so what the caller sends in between lands in order with
/// the connection's own replies.
#[pyclass(name = "EventIterator", module = "wsrs", frozen)]
pub(super) struct PyEventIterator(Py<PyConnection>);

#[pymethods]
impl PyEventIterator {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(&self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        let mut connection = self.0.bind(py).try_borrow_mut()?;
        connection
            .0
            .next_event()
            .map(|event| event_to_py(py, event))
            .transpose()
    }
}
