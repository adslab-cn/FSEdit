package p3s.CSEnc;

import basic.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import p3s.Params;

public class CSEncryptionTest {
    public static void main(String[] args) {
        String pairingParameterPath = "params/MNT224.properties";
        Params params = new Params("params/MNT224.properties");
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Element message = pairing.getG1().newRandomElement().getImmutable();
        CSEncryption csEncryption = new CSEncryption();
        csEncryption.ppGen(params);
        KeyPair_CS csPublicSecretKey = csEncryption.kGen();
        CipherText_CS c = csEncryption.enc(csPublicSecretKey.getCsPublicKey(), message);

        byte[] abyte = new byte[c.getU1().toBytes().length + c.getU2().toBytes().length + c.getE().toBytes().length];
        System.arraycopy(c.getU1().toBytes(), 0, abyte, 0, c.getU1().toBytes().length);
        System.arraycopy(c.getU2().toBytes(), 0, abyte, c.getU1().toBytes().length, c.getU2().toBytes().length);
        System.arraycopy(c.getE().toBytes(), 0, abyte, (c.getU1().toBytes().length + c.getU2().toBytes().length), c.getE().toBytes().length);
//        byte[] abyte = mergeMultipleArrays(Arrays.asList(c.getU1().toBytes(),c.getU2().toBytes(),c.getE().toBytes()));
        Element a =PairingUtils.MapByteArrayToGroup(pairing,abyte,PairingUtils.PairingGroupType.Zr);


        Element recoverMsg = csEncryption.dec(csPublicSecretKey.getCsSecretKey(), c);
        if (message.isEqual(recoverMsg)) {
            System.out.println("dec success");
        } else {
            System.out.println("dec fail");
        }
        Boolean res = csEncryption.kVrf(csPublicSecretKey.getCsSecretKey(), csPublicSecretKey.getCsPublicKey());
        if (res) {
            System.out.println("key ok");
        } else {
            System.out.println("key error");
        }

    }
}
