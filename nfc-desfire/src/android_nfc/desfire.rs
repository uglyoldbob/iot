//! Desfire related cards

use super::keytypes::{CardKeyAuth, CardKeyType};
use jni::objects::{JObject, JValue};
use std::io;

pub struct Ev1 {
    /// This is the com/nxp/nfclib/desfire/IDESFireEV1 object
    inner: jni::objects::GlobalRef,
}

/// The application selected when the caller does not name one: the PICC master
/// application, which is what `getApplicationIDs` reads.
pub const PICC_AID: [u8; 3] = [0, 0, 0];

impl Ev1 {
    pub fn new(g: jni::objects::GlobalRef) -> Self {
        Self { inner: g }
    }

    /// Build the `com.nxp.nfclib.defaultimpl.KeyData` the library expects.
    ///
    /// The `SecretKeySpec` has to be labelled with the JCE algorithm that matches both the
    /// key length and the `KeyType` handed to `authenticate`. Labelling every key `AES` -
    /// which is what this function used to do while ignoring its `keytype` argument - makes
    /// a triple DES key into an object the tag has been told is something else.
    fn make_keydata<'b>(
        env: &mut jni::JNIEnv<'b>,
        keytype: CardKeyType,
        key: &[u8],
    ) -> Result<JObject<'b>, io::Error> {
        if key.len() != keytype.length() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} keys are {} bytes, got {}",
                    keytype.as_str(),
                    keytype.length(),
                    key.len()
                ),
            ));
        }
        let keydata_obj = env
            .new_object("com/nxp/nfclib/defaultimpl/KeyData", "()V", &[])
            .map_err(|e| super::jerr(env, e))?;
        let key_array = env
            .byte_array_from_slice(key)
            .map_err(|e| super::jerr(env, e))?;
        let secret_key_class = env
            .find_class("javax/crypto/spec/SecretKeySpec")
            .map_err(|e| super::jerr(env, e))?;
        let algorithm = env
            .new_string(keytype.jce_algorithm())
            .map_err(|e| super::jerr(env, e))?;
        let secret_key_obj = env
            .new_object(
                secret_key_class,
                "([BLjava/lang/String;)V",
                &[
                    JValue::Object(&JObject::from(key_array)),
                    JValue::Object(&algorithm.into()),
                ],
            )
            .map_err(|e| super::jerr(env, e))?;
        env.call_method(
            &keydata_obj,
            "setKey",
            "(Ljava/security/Key;)V",
            &[jni::objects::JValue::Object(&secret_key_obj)],
        )
        .map_err(|e| super::jerr(env, e))?;
        Ok(keydata_obj)
    }
}

impl super::CardTrait for Ev1 {
    fn select_application(
        &self,
        env: &mut jni::JNIEnv,
        app: Option<&[u8]>,
    ) -> Result<(), io::Error> {
        let app = app.unwrap_or(&PICC_AID);
        if app.len() != 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("DESFire application ids are 3 bytes, got {}", app.len()),
            ));
        }
        let picc_aid = env
            .byte_array_from_slice(app)
            .map_err(|e| super::jerr(env, e))?;

        env.call_method(
            self.inner.as_obj(),
            "selectApplication",
            "([B)V",
            &[JValue::Object(&JObject::from(picc_aid))],
        )
        .map_err(|e| super::jerr(env, e))?;
        Ok(())
    }

    fn list_applications(&self, env: &mut jni::JNIEnv) -> Result<Vec<Vec<u8>>, io::Error> {
        let result = env
            .call_method(
                self.inner.as_obj(),
                "getApplicationIDs",
                "()[I", // Returns int array
                &[],
            )
            .map_err(|e| super::jerr(env, e))?;

        let int_array = result.l().map_err(|e| super::jerr(env, e))?;
        let int_array = jni::objects::JIntArray::from(int_array);
        let len = env
            .get_array_length(&int_array)
            .map_err(|e| super::jerr(env, e))?;
        let mut app_ids = vec![0i32; len as usize];
        env.get_int_array_region(&int_array, 0, &mut app_ids)
            .map_err(|e| super::jerr(env, e))?;

        // Convert each int (AID) to 3-byte array (DESFire AIDs are 3 bytes)
        let result: Vec<Vec<u8>> = app_ids
            .iter()
            .map(|&aid| {
                vec![
                    ((aid >> 16) & 0xFF) as u8,
                    ((aid >> 8) & 0xFF) as u8,
                    (aid & 0xFF) as u8,
                ]
            })
            .collect();

        Ok(result)
    }

    fn authenticate(
        &self,
        env: &mut jni::JNIEnv,
        auth: CardKeyAuth,
        keytype: CardKeyType,
        slot: u8,
        key: &[u8],
    ) -> Result<(), io::Error> {
        let auth_type_class = env
            .find_class("com/nxp/nfclib/desfire/IDESFireEV1$AuthType")
            .map_err(|e| super::jerr(env, e))?;
        let aes = env
            .get_static_field(
                auth_type_class,
                auth.as_str(),
                "Lcom/nxp/nfclib/desfire/IDESFireEV1$AuthType;",
            )
            .map_err(|e| super::jerr(env, e))?
            .l()
            .map_err(|e| super::jerr(env, e))?;

        let key_type_class = env
            .find_class("com/nxp/nfclib/KeyType")
            .map_err(|e| super::jerr(env, e))?;
        // `keytype.nxp_key_type()`, never the name the authority stores: `KeyType` has no
        // constant called `AES`, and used to be looked up under it.
        let jkeytype = env
            .get_static_field(
                key_type_class,
                keytype.nxp_key_type(),
                "Lcom/nxp/nfclib/KeyType;",
            )
            .map_err(|e| super::jerr(env, e))?
            .l()
            .map_err(|e| super::jerr(env, e))?;

        let keydata = Self::make_keydata(env, keytype, key)?;

        env.call_method(self.inner.as_obj(),
            "authenticate",
            "(ILcom/nxp/nfclib/desfire/IDESFireEV1$AuthType;Lcom/nxp/nfclib/KeyType;Lcom/nxp/nfclib/interfaces/IKeyData;)V",
            &[jni::objects::JValue::Int(slot as i32),
                jni::objects::JValue::Object(&aes),
                jni::objects::JValue::Object(&jkeytype),
                jni::objects::JValue::Object(&keydata),
            ]).map_err(|e| super::jerr(env, e))?;
        Ok(())
    }
}
