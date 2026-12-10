//! Event classes and their conversion from core events.

use super::{repr_fields, with_buffer};
use pyo3::prelude::*;
use pyo3::types::PyBool;
use pyo3::types::{PyBytes, PyString};
use wsrs as core;

fn str_eq(left: &Py<PyString>, right: &Py<PyString>) -> bool {
    Python::attach(|py| left.bind(py).as_any().eq(right.bind(py)).unwrap_or(false))
}

fn bytes_eq(left: &Py<PyBytes>, right: &Py<PyBytes>) -> bool {
    Python::attach(|py| left.bind(py).as_bytes() == right.bind(py).as_bytes())
}

fn copy_bytes(data: &Bound<'_, PyAny>) -> PyResult<Py<PyBytes>> {
    let py = data.py();
    Ok(with_buffer(data, |data| PyBytes::new(py, data))?.unbind())
}

#[pyclass(name = "Text", module = "wsrs", frozen, eq, get_all)]
struct PyText {
    data: Py<PyString>,
    finished: bool,
}

impl PartialEq for PyText {
    fn eq(&self, other: &Self) -> bool {
        self.finished == other.finished && str_eq(&self.data, &other.data)
    }
}

#[pymethods]
impl PyText {
    #[new]
    #[pyo3(signature = (data, finished = true))]
    fn new(data: Py<PyString>, finished: bool) -> Self {
        Self { data, finished }
    }

    #[classattr]
    fn __match_args__() -> (&'static str, &'static str) {
        ("data", "finished")
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        repr_fields(
            "Text",
            &[
                ("data", self.data.bind(py).as_any()),
                ("finished", PyBool::new(py, self.finished).as_any()),
            ],
        )
    }
}

#[pyclass(name = "Binary", module = "wsrs", frozen, eq, get_all)]
struct PyBinary {
    data: Py<PyBytes>,
    finished: bool,
}

impl PartialEq for PyBinary {
    fn eq(&self, other: &Self) -> bool {
        self.finished == other.finished && bytes_eq(&self.data, &other.data)
    }
}

#[pymethods]
impl PyBinary {
    #[new]
    #[pyo3(signature = (data, finished = true))]
    fn new(data: &Bound<'_, PyAny>, finished: bool) -> PyResult<Self> {
        Ok(Self {
            data: copy_bytes(data)?,
            finished,
        })
    }

    #[classattr]
    fn __match_args__() -> (&'static str, &'static str) {
        ("data", "finished")
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        repr_fields(
            "Binary",
            &[
                ("data", self.data.bind(py).as_any()),
                ("finished", PyBool::new(py, self.finished).as_any()),
            ],
        )
    }
}

/// Ping and Pong differ in name only.
macro_rules! control_event {
    ($class:ident, $name:literal) => {
        #[pyclass(name = $name, module = "wsrs", frozen, eq, get_all)]
        struct $class {
            data: Py<PyBytes>,
        }

        impl PartialEq for $class {
            fn eq(&self, other: &Self) -> bool {
                bytes_eq(&self.data, &other.data)
            }
        }

        #[pymethods]
        impl $class {
            #[new]
            #[pyo3(signature = (data = None), text_signature = "(data=b'')")]
            fn new(py: Python<'_>, data: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
                Ok(Self {
                    data: match data {
                        Some(data) => copy_bytes(data)?,
                        None => PyBytes::new(py, b"").unbind(),
                    },
                })
            }

            #[classattr]
            fn __match_args__() -> (&'static str,) {
                ("data",)
            }

            fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
                repr_fields($name, &[("data", self.data.bind(py).as_any())])
            }
        }
    };
}

control_event!(PyPing, "Ping");
control_event!(PyPong, "Pong");

#[pyclass(name = "Close", module = "wsrs", frozen, eq, get_all)]
struct PyClose {
    code: u16,
    reason: Py<PyString>,
}

impl PartialEq for PyClose {
    fn eq(&self, other: &Self) -> bool {
        self.code == other.code && str_eq(&self.reason, &other.reason)
    }
}

#[pymethods]
impl PyClose {
    #[new]
    #[pyo3(signature = (code, reason = None), text_signature = "(code, reason='')")]
    fn new(py: Python<'_>, code: u16, reason: Option<Py<PyString>>) -> Self {
        Self {
            code,
            reason: reason.unwrap_or_else(|| PyString::new(py, "").unbind()),
        }
    }

    #[classattr]
    fn __match_args__() -> (&'static str, &'static str) {
        ("code", "reason")
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        repr_fields(
            "Close",
            &[
                ("code", self.code.into_pyobject(py)?.as_any()),
                ("reason", self.reason.bind(py).as_any()),
            ],
        )
    }
}

pub(super) fn event_to_py(py: Python<'_>, event: core::Event<'_>) -> PyResult<Py<PyAny>> {
    Ok(match event {
        core::Event::Text { data, finished } => {
            let data = PyString::new(py, data).unbind();
            Py::new(py, PyText { data, finished })?.into_any()
        }
        core::Event::Binary { data, finished } => {
            let data = PyBytes::new(py, data).unbind();
            Py::new(py, PyBinary { data, finished })?.into_any()
        }
        core::Event::Ping(data) => {
            let data = PyBytes::new(py, data).unbind();
            Py::new(py, PyPing { data })?.into_any()
        }
        core::Event::Pong(data) => {
            let data = PyBytes::new(py, data).unbind();
            Py::new(py, PyPong { data })?.into_any()
        }
        core::Event::Close { code, reason } => {
            let reason = PyString::new(py, reason).unbind();
            Py::new(py, PyClose { code, reason })?.into_any()
        }
    })
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<PyText>()?;
    module.add_class::<PyBinary>()?;
    module.add_class::<PyPing>()?;
    module.add_class::<PyPong>()?;
    module.add_class::<PyClose>()
}
