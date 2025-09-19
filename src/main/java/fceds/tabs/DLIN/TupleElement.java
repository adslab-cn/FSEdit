package fceds.tabs.DLIN;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;

import java.io.Serializable;

//一个三元组
public class TupleElement implements Serializable {
    transient Pairing pairing;
    transient Field field;
    transient Element X;
    byte[] XByte;
    transient Element Y;
    byte[] YByte;
    transient Element Z;
    byte[] ZByte;
    public TupleElement(Pairing pairing, Field field, Element X, Element Y, Element Z){
        this.pairing =pairing;
        this.field = field;
        this.X = X;
        this.Y = Y;
        this.Z = Z;
        this.XByte = this.X.toBytes();
        this.YByte = this.Y.toBytes();
        this.ZByte = this.Z.toBytes();
    }

    public TupleElement(TupleElement e){
        this.pairing =e.pairing;
        this.field = e.field;
        this.X = e.X;
        this.Y = e.Y;
        this.Z = e.Z;
        this.XByte = this.X.toBytes();
        this.YByte = this.Y.toBytes();
        this.ZByte = this.Z.toBytes();
    }
    public static TupleElement zero(Field field){
        Element X = field.newZeroElement().getImmutable();
        Element Y = field.newZeroElement().getImmutable();
        Element Z = field.newZeroElement().getImmutable();
        return new TupleElement(null,field,X,Y,Z);
    }

    public TupleElement duplicate() {
        return new TupleElement(this);
    }

    public TupleElement mulZn(Element e){
        TupleElement result = this.duplicate();
        result.X = result.X.mulZn(e).getImmutable();
        result.Y = result.Y.mulZn(e).getImmutable();
        result.Z = result.Z.mulZn(e).getImmutable();
        return result;
    }

    public TupleElement add(TupleElement e){
        TupleElement result = this.duplicate();
        result.X = result.X.add(e.X).getImmutable();
        result.Y = result.Y.add(e.Y).getImmutable();
        result.Z = result.Z.add(e.Z).getImmutable();
        return result;
    }

    public TupleElement sub(TupleElement e){
        TupleElement result = this.duplicate();
        result.X = result.X.sub(e.X).getImmutable();
        result.Y = result.Y.sub(e.Y).getImmutable();
        result.Z = result.Z.sub(e.Z).getImmutable();
        return result;
    }

    public PairingTupleElement pair(final TupleElement element,Pairing pairing) {
        Element[][] pair = new Element[3][3];
        pair[0][0] = pairing.pairing(this.X,element.X).getImmutable();
        pair[0][1] = pairing.pairing(this.X,element.Y).getImmutable();
        pair[0][2] = pairing.pairing(this.X,element.Z).getImmutable();

        pair[1][0] = pairing.pairing(this.Y,element.X).getImmutable();
        pair[1][1] = pairing.pairing(this.Y,element.Y).getImmutable();
        pair[1][2] = pairing.pairing(this.Y,element.Z).getImmutable();

        pair[2][0] = pairing.pairing(this.Z,element.X).getImmutable();
        pair[2][1] = pairing.pairing(this.Z,element.Y).getImmutable();
        pair[2][2] = pairing.pairing(this.Z,element.Z).getImmutable();
        return new PairingTupleElement(pairing.getGT(),pair);
    }
    //used for symmetric case
    public static PairingTupleElement pair(TupleElement A,TupleElement B,Pairing pairing){
        Element r = pairing.getZr().newElement(2).invert().getImmutable();
        PairingTupleElement res1 = A.pair(B,pairing).mulZn(r);
        PairingTupleElement res2 = B.pair(A,pairing).mulZn(r);
        PairingTupleElement res = res1.add(res2);
        return res;
    }


    @Override
    public boolean equals(Object obj) {
        TupleElement e = (TupleElement) obj;
        return this.X.isEqual(e.X)&&this.Y.isEqual(e.Y)&&this.Z.isEqual(e.Z);
    }
}
