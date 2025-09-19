package mytest.pass.TOABS;

import basic.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.HashSet;
import java.util.Set;

public class TOABSMain {
    public static void main(String[] args) {
        TOABS toabs = new TOABS();
//        String pairingParameterPath = "params/a_160_512.properties";
        String pairingParameterPath = "params/a.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Set<String> allAttr = new HashSet<>();
        TOABSPublicKey mpk = toabs.setUp(pairing, allAttr, 10);
        Element msk = toabs.msk;
        Set<String> userAttr = new HashSet<>();
        for(int i=0;i<4;i++){
            userAttr.add(String.valueOf(i+200));
        }
        userAttr.add(String.valueOf(9+200));
//        userAttr.add(pairing.getZr().newElement(200).getImmutable());
//        userAttr.add(pairing.getZr().newElement(201).getImmutable());
//        userAttr.add(pairing.getZr().newElement(202).getImmutable());
//        userAttr.add(pairing.getZr().newElement(203).getImmutable());
//        userAttr.add(pairing.getZr().newElement(204).getImmutable());
        TOABSUserPrivateKey sk = toabs.keyGen(pairing, mpk, msk, "user1", userAttr);
        Set<String> omigaStar = new HashSet<>();
        for(int i=0;i<7;i++){
            omigaStar.add(String.valueOf(i+200));
        }
//        omigaStar.add(pairing.getZr().newElement(200).getImmutable());
//        omigaStar.add(pairing.getZr().newElement(201).getImmutable());
//        omigaStar.add(pairing.getZr().newElement(202).getImmutable());
//        omigaStar.add(pairing.getZr().newElement(203).getImmutable());
//        omigaStar.add(pairing.getZr().newElement(204).getImmutable());
//        omigaStar.add(pairing.getZr().newElement(205).getImmutable());
//        omigaStar.add(pairing.getZr().newElement(206).getImmutable());
        TOABSPartSignature partSignature = toabs.signOut(pairing, mpk, sk, userAttr, 3, omigaStar);

//        Map<Integer,Element> userAttr = new HashMap<>();
//        userAttr.put(200,pairing.getZr().newElement(200).getImmutable());
//        userAttr.put(201,pairing.getZr().newElement(201).getImmutable());
//        userAttr.put(202,pairing.getZr().newElement(202).getImmutable());
//        userAttr.put(203,pairing.getZr().newElement(203).getImmutable());
//        userAttr.put(204,pairing.getZr().newElement(204).getImmutable());
//        TOABSUserPrivateKey sk = toabs.keyGen(pairing, mpk, msk, "user1", userAttr);
//        Map<Integer,Element> omigaStar = new HashMap<>();
//        omigaStar.put(200,pairing.getZr().newElement(200).getImmutable());
//        omigaStar.put(201,pairing.getZr().newElement(201).getImmutable());
//        omigaStar.put(202,pairing.getZr().newElement(202).getImmutable());
//        omigaStar.put(203,pairing.getZr().newElement(203).getImmutable());
//        omigaStar.put(204,pairing.getZr().newElement(204).getImmutable());
//        omigaStar.put(205,pairing.getZr().newElement(205).getImmutable());
//        omigaStar.put(206,pairing.getZr().newElement(206).getImmutable());
        byte[] M = new String("hello world").getBytes();
        TOABSSignature signature = toabs.sign(pairing, mpk, sk, M, partSignature);
        try {
            int x = PairingUtils.SerCipherParameter(signature).length;
            System.out.println(x);
        }catch (Exception e){
            e.printStackTrace();
        }

        int res = toabs.verify(pairing, mpk, signature, M);
        String id = toabs.trace(toabs.st, signature);
        System.out.println("trace result: "+ id);

    }
}
