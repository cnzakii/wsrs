//! Python bindings for the WebSocket library.

use pyo3::exceptions::{PyException, PyOverflowError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyAny, PyBytes, PyDict, PyMemoryView, PyModule, PyString};
use wsrs as core;

mod connection;
mod events;
mod handshake;

pyo3::create_exception!(wsrs, ProtocolError, PyException);
pyo3::create_exception!(wsrs, LocalProtocolError, ProtocolError);
pyo3::create_exception!(wsrs, HandshakeError, ProtocolError);
pyo3::create_exception!(wsrs, InvalidRequest, HandshakeError);
pyo3::create_exception!(wsrs, InvalidResponse, HandshakeError);

/// A Python `enum.Enum` class created when the module loads, and its members
/// in declaration order, each beside the Rust value it stands for, so the one
/// table defines both the Python class and the conversions.
struct PyEnum<T: 'static> {
    name: &'static str,
    members: &'static [(T, &'static str)],
    cell: PyOnceLock<(Py<PyAny>, Vec<Py<PyAny>>)>,
}

impl<T: Copy + PartialEq> PyEnum<T> {
    const fn new(name: &'static str, members: &'static [(T, &'static str)]) -> Self {
        Self {
            name,
            members,
            cell: PyOnceLock::new(),
        }
    }

    fn get(&self, py: Python<'_>) -> PyResult<&(Py<PyAny>, Vec<Py<PyAny>>)> {
        self.cell.get_or_try_init(py, || {
            let kwargs = PyDict::new(py);
            kwargs.set_item("module", "wsrs")?;
            kwargs.set_item("qualname", self.name)?;
            let names: Vec<_> = self.members.iter().map(|(_, name)| *name).collect();
            let class = py
                .import("enum")?
                .getattr("Enum")?
                .call((self.name, names), Some(&kwargs))?;
            let members = self
                .members
                .iter()
                .map(|(_, name)| Ok(class.getattr(*name)?.unbind()))
                .collect::<PyResult<_>>()?;
            Ok((class.unbind(), members))
        })
    }

    /// The cached member for `value`.
    fn member(&self, py: Python<'_>, value: T) -> PyResult<Py<PyAny>> {
        let members = &self.get(py)?.1;
        Ok(self
            .members
            .iter()
            .position(|(member, _)| *member == value)
            .map_or_else(|| py.None(), |index| members[index].clone_ref(py)))
    }

    /// The Rust value of `value`, if it is one of the members.
    fn value_of(&self, value: &Bound<'_, PyAny>) -> PyResult<Option<T>> {
        let members = &self.get(value.py())?.1;
        Ok(members
            .iter()
            .position(|member| value.is(member))
            .map(|index| self.members[index].0))
    }
}

static ROLE: PyEnum<core::Role> = PyEnum::new(
    "Role",
    &[
        (core::Role::Client, "CLIENT"),
        (core::Role::Server, "SERVER"),
    ],
);
static STATE: PyEnum<core::State> = PyEnum::new(
    "State",
    &[
        (core::State::Open, "OPEN"),
        (core::State::Closing, "CLOSING"),
        (core::State::Closed, "CLOSED"),
    ],
);

fn role(value: &Bound<'_, PyAny>) -> PyResult<core::Role> {
    ROLE.value_of(value)?
        .ok_or_else(|| PyTypeError::new_err("role must be a Role member"))
}

fn local_error(error: core::LocalProtocolError) -> PyErr {
    LocalProtocolError::new_err(error.to_string())
}

/// For a constructor or a function that was given an invalid setting.
fn value_error(error: core::LocalProtocolError) -> PyErr {
    PyValueError::new_err(error.to_string())
}

/// An int argument whose valid values the core checks. An int beyond `T`'s
/// range becomes `T::MAX`, which no core function accepts, so a huge or
/// negative int fails with the same error as any other invalid one instead
/// of `OverflowError`. Other types still raise `TypeError`.
struct Int<T>(T);

macro_rules! int_argument {
    ($($int:ty),*) => {$(
        impl<'py> FromPyObject<'_, 'py> for Int<$int> {
            type Error = PyErr;

            fn extract(value: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
                match value.extract::<$int>() {
                    Err(error) if error.is_instance_of::<PyOverflowError>(value.py()) => {
                        Ok(Self(<$int>::MAX))
                    }
                    result => result.map(Self),
                }
            }
        }
    )*};
}

int_argument!(u8, u16, u32);

/// Runs `consume` over the bytes of a buffer-protocol object.
///
/// Immutable `bytes` are borrowed directly. Other buffers are copied first
/// because another thread may mutate them while they are read.
fn with_buffer<R>(value: &Bound<'_, PyAny>, consume: impl FnOnce(&[u8]) -> R) -> PyResult<R> {
    if let Ok(bytes) = value.cast::<PyBytes>() {
        return Ok(consume(bytes.as_bytes()));
    }
    // `tobytes()` copies straight into new storage; `PyBytes::new_with` would
    // zero the storage first, an extra pass over large payloads.
    let view = PyMemoryView::from(value)?;
    let bytes = view.call_method0("tobytes")?.cast_into::<PyBytes>()?;
    Ok(consume(bytes.as_bytes()))
}

/// The bytes of an ASCII `str` or a buffer-protocol object.
fn text_or_buffer(value: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(text) = value.cast::<PyString>() {
        let text = text.to_str()?;
        if !text.is_ascii() {
            return Err(PyValueError::new_err("header str inputs must be ASCII"));
        }
        Ok(text.as_bytes().to_vec())
    } else {
        with_buffer(value, <[u8]>::to_vec)
    }
}

/// Formats `Class(name=value, ...)` from each value's Python `repr()`.
fn repr_fields(class: &str, fields: &[(&str, &Bound<'_, PyAny>)]) -> PyResult<String> {
    let fields = fields
        .iter()
        .map(|(name, value)| Ok(format!("{name}={}", value.repr()?)))
        .collect::<PyResult<Vec<_>>>()?;
    Ok(format!("{class}({})", fields.join(", ")))
}

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = module.py();
    module.add(ROLE.name, &ROLE.get(py)?.0)?;
    module.add(STATE.name, &STATE.get(py)?.0)?;
    module.add("ProtocolError", py.get_type::<ProtocolError>())?;
    module.add("LocalProtocolError", py.get_type::<LocalProtocolError>())?;
    module.add("HandshakeError", py.get_type::<HandshakeError>())?;
    module.add("InvalidRequest", py.get_type::<InvalidRequest>())?;
    module.add("InvalidResponse", py.get_type::<InvalidResponse>())?;
    events::register(module)?;
    handshake::register(module)?;
    module.add_class::<connection::PyConnection>()?;
    // Not part of the API, but on the module so that `__init__` makes the
    // type immortal like the others: one instance is made per `events()`.
    module.add_class::<connection::PyEventIterator>()
}
