package p3s.pch;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;


public class My_Util {
    //字符串生成Element
    public static void elementFromString(Element h, String s) {
        MessageDigest md = null;
        try {
            md= MessageDigest.getInstance("SHA-1");
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
        byte[] digest = md.digest(s.getBytes());
        h.setFromHash(digest, 0, digest.length);
    }
    //two Element to one byte []
    public static byte[] elementsToBytes(Element e1, Element e2, int length){
        byte[] b1 = e1.duplicate().toBytes();
        byte[] b2 = e2.duplicate().toBytes();
        byte[] sum =new byte[2*length] ;
        System.arraycopy(b1,0,sum,0,length);
        System.arraycopy(b2,0,sum,length,length);
        return sum ;
    }
    public static Element[] bytesToElements(byte[] bytes, int length, Field Zr){
        byte[] b1=new byte[length];
        byte[] b2=new byte[length];
        System.arraycopy(bytes,0,b1,0,length);
        System.arraycopy(bytes,length,b2,0,length);
        Element e1 =Zr.newElementFromBytes(b1);
        Element e2 =Zr.newElementFromBytes(b2);
        Element[] e ={e1,e2} ;
        return  e;
    }

    public static byte[] elementsListToBytes(ArrayList<Element> list){
        int size = list.size();
        int length=list.get(0).getLengthInBytes();
        byte[] bytes = new byte[size*length];
        for (int i = 0;i<size;i++){
            byte[] b = list.get(i).duplicate().toBytes() ;
            System.arraycopy(b,0,bytes,i*length,length);
        }
        return bytes ;
    }
}
