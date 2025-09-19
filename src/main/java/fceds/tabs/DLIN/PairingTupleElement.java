package fceds.tabs.DLIN;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;

public class PairingTupleElement {
    transient Field field;
    transient Element[][] E;
    byte[][][] EByte;
    PairingTupleElement(Field field, Element[][] E){
        this.field = field;
        this.E = E;
        this.EByte = new byte[this.E.length][this.E[0].length][];
        for(int i=0;i<this.E.length;i++){
            for(int j=0;j<this.E[0].length;j++){
                this.EByte[i][j] = this.E[i][j].toBytes();
            }
        }
    }
    public PairingTupleElement(final PairingTupleElement element) {
        this.field = element.field;
        Element[][] E = new Element[element.E.length][element.E[0].length];
        this.EByte = new byte[E.length][E[0].length][];
        for(int i=0;i<element.E.length;i++){
            for(int j=0;j<element.E[i].length;j++){
                E[i][j] = element.E[i][j];
                this.EByte[i][j] = E[i][j].toBytes();
            }
        }
        this.E = E;
    }

    public PairingTupleElement duplicate() {
        return new PairingTupleElement(this);
    }

    public PairingTupleElement add(final PairingTupleElement e) {
        PairingTupleElement result = this.duplicate();
        PairingTupleElement element = e;
        for(int i=0;i<result.E.length;i++){
            for(int j=0;j<result.E[i].length;j++){
                result.E[i][j] = result.E[i][j].add( element.E[i][j]).getImmutable();
            }
        }
        return result;
    }
    public PairingTupleElement mul(final Element e) {
        PairingTupleElement result = this.duplicate();
        PairingTupleElement element = (PairingTupleElement) e;
        for(int i=0;i<result.E.length;i++){
            for(int j=0;j<result.E[i].length;j++){
                result.E[i][j] = result.E[i][j].mul( element.E[i][j] ).getImmutable();
            }
        }
        return result;
    }
    public PairingTupleElement mulZn(Element e) {
        PairingTupleElement result = this.duplicate();
        for(int i=0;i<result.E.length;i++){
            for(int j=0;j<result.E[i].length;j++){
                result.E[i][j] = result.E[i][j].mulZn( e ).getImmutable();
            }
        }
        return result;
    }

    public static PairingTupleElement zero(final Field field) {
        Element[][] E = new Element[3][3];
        for(int i=0;i<3;i++){
            for(int j=0;j<3;j++){
                E[i][j] = field.newZeroElement().getImmutable();
            }
        }
        return new PairingTupleElement(field,E);
    }

//    public PairingThreeElement duplicate() {
//        return new PairingThreeElement(this);
//    }

    public boolean isEqual(PairingTupleElement e) {
        if (e == this) {
            return true;
        } else if (!(e instanceof PairingTupleElement)) {
            return false;
        } else {
            PairingTupleElement element = (PairingTupleElement) e;
            Boolean res = true;
            for(int i=0;i<this.E.length;i++){
                for(int j=0;j<this.E[i].length;j++){
                    if(!this.E[i][j].isEqual(element.E[i][j])){
                        System.out.println("================  "+i+"-"+j+"  PairingTupleElement verify fail===================");
                        res =false;
//                        break;
                    }
                }
//                if(!res){
//                    break;
//                }
            }
            return res;
        }
    }
}
