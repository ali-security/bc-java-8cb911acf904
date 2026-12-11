package org.bouncycastle.asn1.test;

import java.io.ByteArrayInputStream;
import java.io.IOException;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1RelativeOID;
import org.bouncycastle.asn1.ASN1StreamParser;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.BERTags;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.SimpleTest;

public class RelativeOIDTest
    extends SimpleTest
{
    private static final byte[] req1 = Hex.decode("0D03813403");
    private static final byte[] req2 = Hex.decode("0D082A36FFFFFFDD6311");

    public String getName()
    {
        return "RelativeOID";
    }

    private void recodeCheck(String oid, byte[] enc) throws IOException
    {
        ByteArrayInputStream bIn = new ByteArrayInputStream(enc);
        ASN1InputStream aIn = new ASN1InputStream(bIn);

        ASN1RelativeOID o = new ASN1RelativeOID(oid);
        ASN1RelativeOID encO = (ASN1RelativeOID)aIn.readObject();

        if (!o.equals(encO))
        {
            fail("relative OID didn't match", o, encO);
        }

        byte[] bytes = o.getEncoded(ASN1Encoding.DER);

        if (bytes.length != enc.length)
        {
            fail("failed length test");
        }

        for (int i = 0; i != enc.length; i++)
        {
            if (bytes[i] != enc[i])
            {
                fail("failed comparison test", new String(Hex.encode(enc)), new String(Hex.encode(bytes)));
            }
        }
    }

    private void checkValid(String oid) throws IOException
    {
        ASN1RelativeOID o = new ASN1RelativeOID(oid);
        o = (ASN1RelativeOID)ASN1Primitive.fromByteArray(o.getEncoded());
        if (!o.getId().equals(oid))
        {
            fail("failed relative oid check for " + oid);
        }
    }

    private void checkInvalid(String oid)
    {
        try
        {
            new ASN1RelativeOID(oid);
            fail("failed to catch bad relative oid: " + oid);
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }
    }

    private void branchCheck(String stem, String branch)
    {
        String expected = stem + "." + branch;
        String actual = new ASN1RelativeOID(stem).branch(branch).getId();

        if (!expected.equals(actual))
        {
            fail("failed 'branch' check for " + stem + "/" + branch);
        }
    }

    private static byte[] encodeRelativeOid(byte[] contents)
        throws IOException
    {
        byte[] enc = new DEROctetString(contents).getEncoded();
        enc[0] = (byte)BERTags.RELATIVE_OID;
        return enc;
    }

    private static byte[] repeatedContents(int length)
    {
        // every 0x01 octet is a single-octet subidentifier
        byte[] contents = new byte[length];
        for (int i = 0; i != length; i++)
        {
            contents[i] = 0x01;
        }
        return contents;
    }

    private static String repeatedRelativeOid(int count)
    {
        StringBuffer sb = new StringBuffer("1");
        for (int i = 1; i < count; i++)
        {
            sb.append(".1");
        }
        return sb.toString();
    }

    private static String digits(int count)
    {
        StringBuffer sb = new StringBuffer();
        for (int i = 0; i < count; i++)
        {
            sb.append('9');
        }
        return sb.toString();
    }

    private void checkLimitCause(IOException e)
    {
        Throwable cause = e.getCause();
        isTrue("unexpected cause: " + cause, cause instanceof IllegalArgumentException
            && "exceeded relative OID contents length limit".equals(cause.getMessage()));
    }

    private void contentsLengthLimitCheck()
        throws IOException
    {
        // contents at the 4096 octet limit are accepted
        byte[] maxContents = repeatedContents(4096);
        ASN1RelativeOID maxOid = (ASN1RelativeOID)ASN1Primitive.fromByteArray(encodeRelativeOid(maxContents));
        isEquals(4 + 4096, maxOid.getEncoded().length);
        isEquals(maxOid, ASN1RelativeOID.fromContents(maxContents));
        isEquals(maxOid, new ASN1RelativeOID(maxOid.getId()));

        // contents over the limit are rejected on every parsing path
        byte[] overContents = repeatedContents(4097);
        byte[] overEnc = encodeRelativeOid(overContents);
        try
        {
            new ASN1InputStream(overEnc).readObject();
            fail("no exception on 4097 octet relative OID");
        }
        catch (IOException e)
        {
            checkLimitCause(e);
        }

        try
        {
            new ASN1StreamParser(overEnc).readObject();
            fail("no exception on 4097 octet relative OID via stream parser");
        }
        catch (IOException e)
        {
            checkLimitCause(e);
        }

        try
        {
            ASN1RelativeOID.getInstance(overEnc);
            fail("no exception on 4097 octet relative OID via getInstance");
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }

        try
        {
            ASN1RelativeOID.fromContents(overContents);
            fail("no exception on 4097 octet relative OID via fromContents");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("exceeded relative OID contents length limit", e.getMessage());
        }

        ASN1TaggedObject tagged = (ASN1TaggedObject)ASN1Primitive.fromByteArray(
            new DERTaggedObject(false, 0, new DEROctetString(overContents)).getEncoded());
        try
        {
            ASN1RelativeOID.getInstance(tagged, false);
            fail("no exception on 4097 octet implicitly tagged relative OID");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("exceeded relative OID contents length limit", e.getMessage());
        }

        // a single huge subidentifier, expensive to convert to its decimal string form
        byte[] hugeArc = new byte[1 << 16];
        for (int i = 0; i != hugeArc.length; i++)
        {
            hugeArc[i] = (byte)0xFF;
        }
        hugeArc[hugeArc.length - 1] = 0x7F;
        try
        {
            ASN1Primitive.fromByteArray(encodeRelativeOid(hugeArc));
            fail("no exception on relative OID with huge subidentifier");
        }
        catch (IOException e)
        {
            checkLimitCause(e);
        }

        // every "1" arc encodes as a single octet
        isEquals(4 + 4096, new ASN1RelativeOID(repeatedRelativeOid(4096)).getEncoded().length);
        try
        {
            new ASN1RelativeOID(repeatedRelativeOid(4097));
            fail("no exception on 4097 octet relative OID string");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("exceeded relative OID contents length limit", e.getMessage());
        }

        try
        {
            new ASN1RelativeOID(digits(4 * 4096));
            fail("no exception on over-long relative OID string");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("exceeded relative OID contents length limit", e.getMessage());
        }

        ASN1RelativeOID stem = new ASN1RelativeOID(repeatedRelativeOid(4095));
        isEquals(4 + 4096, stem.branch("1").getEncoded().length);
        try
        {
            stem.branch("1.1");
            fail("no exception on 4097 octet relative OID branch");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("exceeded relative OID contents length limit", e.getMessage());
        }

        try
        {
            new ASN1RelativeOID("1.2").branch(digits(4 * 4096));
            fail("no exception on over-long relative OID branch string");
        }
        catch (IllegalArgumentException e)
        {
            isEquals("exceeded relative OID contents length limit", e.getMessage());
        }
    }

    public void performTest()
        throws IOException
    {
        recodeCheck("180.3", req1);
        recodeCheck("42.54.34359733987.17", req2);

        checkValid("0");
        checkValid("37");
        checkValid("0.1");
        checkValid("1.0");
        checkValid("1.0.2");
        checkValid("1.0.20");
        checkValid("1.0.200");
        checkValid("1.1.127.32512.8323072.2130706432.545460846592.139637976727552.35747322042253312.9151314442816847872");
        checkValid("1.2.123.12345678901.1.1.1");
        checkValid("2.25.196556539987194312349856245628873852187.1");
        checkValid("3.1");
        checkValid("37.196556539987194312349856245628873852187.100");
        checkValid("192.168.1.1");

        checkInvalid("00");
        checkInvalid("0.01");
        checkInvalid("00.1");
        checkInvalid("1.00.2");
        checkInvalid("1.0.02");
        checkInvalid("1.2.00");
        checkInvalid(".1");
        checkInvalid("..1");
        checkInvalid("3..1");
        checkInvalid(".123452");
        checkInvalid("1.");
        checkInvalid("1.345.23.34..234");
        checkInvalid("1.345.23.34.234.");
        checkInvalid(".12.345.77.234");
        checkInvalid(".12.345.77.234.");
        checkInvalid("1.2.3.4.A.5");
        checkInvalid("1,2");

        branchCheck("1.1", "2.2");

        contentsLengthLimitCheck();
    }

    public static void main(String[] args)
    {
        runTest(new RelativeOIDTest());
    }
}
