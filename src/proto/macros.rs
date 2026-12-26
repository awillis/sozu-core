//! Declarative macros eliminating boilerplate across Protocol Buffers wire enums,
//! bidirectional domain conversions, and canonical `textproto` symbol tables.

macro_rules! define_proto_enum {
    // Form 1: Both Proto and Domain enums share `Unspecified = 0` + identical variant names.
    (
        with_unspecified($vis:vis $Proto:ident <=> $Domain:ty, field = $field:literal) {
            Unspecified = 0 => ($unspec_full:literal, $unspec_short:literal),
            $($Variant:ident = $tag:literal => ($full:literal, $short:literal)),+ $(,)?
        }
    ) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
        #[repr(i32)]
        $vis enum $Proto {
            Unspecified = 0,
            $($Variant = $tag,)+
        }

        impl $Proto {
            #[allow(dead_code)]
            pub fn name_from_i32(value: i32) -> Option<&'static str> {
                match Self::try_from(value).ok()? {
                    Self::Unspecified => Some($unspec_full),
                    $(Self::$Variant => Some($full),)+
                }
            }

            #[allow(dead_code)]
            pub fn parse_textproto(s: &str) -> Option<i32> {
                match s {
                    $unspec_full | $unspec_short => Some(Self::Unspecified as i32),
                    $($full | $short => Some(Self::$Variant as i32),)+
                    _ => None,
                }
            }

            pub fn decode_domain(value: i32) -> Result<$Domain, crate::proto::ProtoError> {
                match Self::try_from(value) {
                    Ok(Self::Unspecified) => Ok(<$Domain>::Unspecified),
                    $(Ok(Self::$Variant) => Ok(<$Domain>::$Variant),)+
                    Err(_) => Err(crate::proto::ProtoError::InvalidEnum {
                        field: $field,
                        value,
                    }),
                }
            }
        }

        impl From<$Domain> for $Proto {
            fn from(value: $Domain) -> Self {
                match value {
                    <$Domain>::Unspecified => Self::Unspecified,
                    $(<$Domain>::$Variant => Self::$Variant,)+
                }
            }
        }
    };

    // Form 2: Proto has `Unspecified = 0`, Domain has NO `Unspecified` (`0` is rejected).
    (
        non_zero($vis:vis $Proto:ident <=> $Domain:ty, field = $field:literal) {
            Unspecified = 0 => ($unspec_full:literal, $unspec_short:literal),
            $($Variant:ident = $tag:literal => ($full:literal, $short:literal)),+ $(,)?
        }
    ) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
        #[repr(i32)]
        $vis enum $Proto {
            Unspecified = 0,
            $($Variant = $tag,)+
        }

        impl $Proto {
            #[allow(dead_code)]
            pub fn name_from_i32(value: i32) -> Option<&'static str> {
                match Self::try_from(value).ok()? {
                    Self::Unspecified => Some($unspec_full),
                    $(Self::$Variant => Some($full),)+
                }
            }

            #[allow(dead_code)]
            pub fn parse_textproto(s: &str) -> Option<i32> {
                match s {
                    $unspec_full | $unspec_short => Some(Self::Unspecified as i32),
                    $($full | $short => Some(Self::$Variant as i32),)+
                    _ => None,
                }
            }

            pub fn decode_domain(value: i32) -> Result<$Domain, crate::proto::ProtoError> {
                match Self::try_from(value) {
                    $(Ok(Self::$Variant) => Ok(<$Domain>::$Variant),)+
                    _ => Err(crate::proto::ProtoError::InvalidEnum {
                        field: $field,
                        value,
                    }),
                }
            }
        }

        impl From<$Domain> for $Proto {
            fn from(value: $Domain) -> Self {
                match value {
                    $(<$Domain>::$Variant => Self::$Variant,)+
                }
            }
        }
    };

    // Form 3: Proto `Unspecified = 0` decodes to an explicit fallback Domain variant.
    (
        default_zero($vis:vis $Proto:ident <=> $Domain:ty, default = $Fallback:ident, field = $field:literal) {
            Unspecified = 0 => ($unspec_full:literal, $unspec_short:literal),
            $($Variant:ident = $tag:literal => ($full:literal, $short:literal)),+ $(,)?
        }
    ) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
        #[repr(i32)]
        $vis enum $Proto {
            Unspecified = 0,
            $($Variant = $tag,)+
        }

        impl $Proto {
            #[allow(dead_code)]
            pub fn name_from_i32(value: i32) -> Option<&'static str> {
                match Self::try_from(value).ok()? {
                    Self::Unspecified => Some($unspec_full),
                    $(Self::$Variant => Some($full),)+
                }
            }

            #[allow(dead_code)]
            pub fn parse_textproto(s: &str) -> Option<i32> {
                match s {
                    $unspec_full | $unspec_short => Some(Self::Unspecified as i32),
                    $($full | $short => Some(Self::$Variant as i32),)+
                    _ => None,
                }
            }

            pub fn decode_domain(value: i32) -> Result<$Domain, crate::proto::ProtoError> {
                match Self::try_from(value) {
                    Ok(Self::Unspecified) => Ok(<$Domain>::$Fallback),
                    $(Ok(Self::$Variant) => Ok(<$Domain>::$Variant),)+
                    Err(_) => Err(crate::proto::ProtoError::InvalidEnum {
                        field: $field,
                        value,
                    }),
                }
            }
        }

        impl From<$Domain> for $Proto {
            fn from(value: $Domain) -> Self {
                match value {
                    $(<$Domain>::$Variant => Self::$Variant,)+
                }
            }
        }
    };

    // Form 4: Proto-only enum with `textproto` name/parse helpers (e.g., payload-bearing `NodeType`).
    (
        proto_only($vis:vis $Proto:ident) {
            Unspecified = 0 => ($unspec_full:literal, $unspec_short:literal),
            $($Variant:ident = $tag:literal => ($full:literal, $short:literal)),+ $(,)?
        }
    ) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
        #[repr(i32)]
        $vis enum $Proto {
            Unspecified = 0,
            $($Variant = $tag,)+
        }

        impl $Proto {
            #[allow(dead_code)]
            pub fn name_from_i32(value: i32) -> Option<&'static str> {
                match Self::try_from(value).ok()? {
                    Self::Unspecified => Some($unspec_full),
                    $(Self::$Variant => Some($full),)+
                }
            }

            #[allow(dead_code)]
            pub fn parse_textproto(s: &str) -> Option<i32> {
                match s {
                    $unspec_full | $unspec_short => Some(Self::Unspecified as i32),
                    $($full | $short => Some(Self::$Variant as i32),)+
                    _ => None,
                }
            }
        }
    };
}
