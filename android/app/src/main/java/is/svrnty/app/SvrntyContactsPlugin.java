package is.svrnty.app;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.provider.ContactsContract;
import androidx.activity.result.ActivityResult;
import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.ActivityCallback;
import com.getcapacitor.annotation.CapacitorPlugin;

/**
 * ANDROID-PORT: phonebook picker for invite targeting.
 *
 * IMPORTANT — svrnty contacts are cryptographic identities, not phonebook
 * entries. This plugin returns ONLY what a phone contact can honestly offer:
 * display name, phone numbers, emails. It never fabricates a fingerprint or
 * key. The JS layer uses the result to target an INVITE (the /c/{code}#{key}
 * ceremony via SMS/deep-link), never to mint a contact record — an imported
 * phonebook row with no keys cannot be a svrnty contact by construction.
 *
 * Picker runs through ACTION_PICK so no READ_CONTACTS permission is needed:
 * the user grants access to exactly one row per pick.
 */
@CapacitorPlugin(name = "SvrntyContacts")
public class SvrntyContactsPlugin extends Plugin {

    @PluginMethod
    public void pickContact(PluginCall call) {
        Intent intent = new Intent(Intent.ACTION_PICK, ContactsContract.Contacts.CONTENT_URI);
        startActivityForResult(call, intent, "pickResult");
    }

    @ActivityCallback
    private void pickResult(PluginCall call, ActivityResult result) {
        if (result.getResultCode() != Activity.RESULT_OK || result.getData() == null) {
            call.resolve(new JSObject().put("cancelled", true));
            return;
        }
        Uri uri = result.getData().getData();
        if (uri == null) {
            call.reject("no contact uri");
            return;
        }
        String contactId = null;
        String name = null;
        try (Cursor c = getContext().getContentResolver().query(
                uri,
                new String[]{ContactsContract.Contacts._ID, ContactsContract.Contacts.DISPLAY_NAME},
                null, null, null)) {
            if (c != null && c.moveToFirst()) {
                contactId = c.getString(0);
                name = c.getString(1);
            }
        }
        if (contactId == null) {
            call.reject("could not read contact");
            return;
        }

        JSArray phones = queryColumn(
            ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
            ContactsContract.CommonDataKinds.Phone.CONTACT_ID,
            contactId,
            ContactsContract.CommonDataKinds.Phone.NUMBER);
        JSArray emails = queryColumn(
            ContactsContract.CommonDataKinds.Email.CONTENT_URI,
            ContactsContract.CommonDataKinds.Email.CONTACT_ID,
            contactId,
            ContactsContract.CommonDataKinds.Email.ADDRESS);

        JSObject out = new JSObject()
            .put("cancelled", false)
            .put("name", name == null ? "" : name)
            .put("phones", phones)
            .put("emails", emails);
        call.resolve(out);
    }

    private JSArray queryColumn(Uri table, String idCol, String contactId, String valueCol) {
        JSArray out = new JSArray();
        try (Cursor c = getContext().getContentResolver().query(
                table, new String[]{valueCol},
                idCol + " = ?", new String[]{contactId}, null)) {
            if (c != null) {
                while (c.moveToNext()) out.put(c.getString(0));
            }
        }
        return out;
    }
}
