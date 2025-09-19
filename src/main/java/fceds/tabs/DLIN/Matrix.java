/*
 * Copyright (c) 2016 Gijs Van Laer
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package fceds.tabs.DLIN;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;

import java.io.Serializable;
import java.util.Arrays;

public class Matrix implements Serializable {
    private transient Element[][] elements;
    byte[][][] elementsByte;

    public Matrix(final Element[][] elements) {
        this.elements = elements;
        this.elementsByte = new byte[this.elements.length][this.elements[0].length][];
        for(int i=0;i<this.elements.length;i++){
            for(int j=0;j<this.elements[0].length;j++){
                this.elementsByte[i][j] = this.elements[i][j].toBytes();
            }
        }
    }

    public static Matrix random(final Field field, final int m, final int n) {
        if (m == 0 || n == 0) {
            return null;
        }
        Element[][] elements = new Element[m][n];
        for (int i = 0; i < m; i++)
            for (int j = 0; j < n; j++)
                elements[i][j] = field.newRandomElement().getImmutable();
        return new Matrix(elements);
    }

    public static Matrix zero(final Field field, final int m, final int n) {
        if (m == 0 || n == 0) {
            return null;
        }
        Element[][] elements = new Element[m][n];
        for (int i = 0; i < m; i++)
            for (int j = 0; j < n; j++)
                elements[i][j] = field.newZeroElement().getImmutable();
        return new Matrix(elements);
    }
    public static Element[][] zeroE(final Field field, final int m, final int n) {
        if (m == 0 || n == 0) {
            return null;
        }
        Element[][] elements = new Element[m][n];
        for (int i = 0; i < m; i++)
            for (int j = 0; j < n; j++)
                elements[i][j] = field.newZeroElement().getImmutable();
        return elements;
    }
    public Element get(final int rowIndex, final int colIndex) {
        return elements[rowIndex][colIndex];
    }

    public void set(final int rowIndex, final int colIndex, final Element element) {
        elements[rowIndex][colIndex] = element;
    }

    public int getNumberOfCols() {
        return getNumberOfRows() != 0 ? elements[0].length : 0;
    }

    public int getNumberOfRows() {
        return elements.length;
    }

    public Matrix getTranspose() {
        int m = getNumberOfRows();
        int n = getNumberOfCols();
        Element[][] elementsT = new Element[n][m];
        for (int i = 0; i < m; i++) {
            for (int j = 0; j < n; j++) {
                elementsT[j][i] = elements[i][j].getImmutable();
            }
        }
        return new Matrix(elementsT);
    }

    //正常矩阵相乘
    public Matrix multiply(final Matrix B) {
        final int mA = getNumberOfRows();
        final int nA = getNumberOfCols();
        final int mB = B.getNumberOfRows();
        final int nB = B.getNumberOfCols();
        if (nA != mB) {
            throw new IllegalArgumentException("Illegal matrix dimensions.");
        }
        final Element[][] C = new Element[mA][nB];
        for (int i = 0; i < mA; i++) {
            for (int j = 0; j < nB; j++) {
                for (int k = 0; k < nA; k++) {
                    if (C[i][j] == null) {
                        C[i][j] = elements[0][0].getField().newZeroElement().getImmutable();
                    }
                    C[i][j] = C[i][j].add( elements[i][k].mul(B.get(k, j)) );
                }
            }
        }
        return new Matrix(C);
    }

    public Matrix multiply(final Element B) {
        final int mA = getNumberOfRows();
        final int nA = getNumberOfCols();

        final Element[][] C = new Element[mA][nA];
        for (int i = 0; i < mA; i++) {
            for (int j = 0; j < nA; j++) {
                for (int k = 0; k < nA; k++) {
                    C[i][j] = elements[i][k].mulZn(B).getImmutable();
                }
            }
        }
        return new Matrix(C);
    }

    public Vector multiply(final Vector v) {
        final int m = getNumberOfRows();
        final int n = getNumberOfCols();
        if (v.getLength() != n) {
            throw new IllegalArgumentException("Illegal matrix dimensions.");
        }
        Element[] y = new Element[m];
        for (int i = 0; i < m; i++) {
            for (int j = 0; j < n; j++) {
                if (y[i] == null) {
                    y[i] = v.get(0).getField().newZeroElement().getImmutable();
                }
                y[i] = y[i].add(v.get(j).mulZn(elements[i][j]));
            }
        }
        return new Vector(y);
    }

    public NewVector mulZn(final NewVector v) {
        final int m = getNumberOfRows();
        final int n = getNumberOfCols();
        if (v.getLength() != n) {
            throw new IllegalArgumentException("Illegal matrix dimensions.");
        }
        TupleElement[] y = new TupleElement[m];
        for (int i = 0; i < m; i++) {
            for (int j = 0; j < n; j++) {
                if (y[i] == null) {
                    y[i] = TupleElement.zero(v.get(j).field);
                }
                y[i] = y[i].add( v.get(j).mulZn(elements[i][j]) );
            }
        }
        return new NewVector(y);
    }
    public Vector getColumn(int col) {
        Element[] element = new Element[elements.length];
        for (int i=0;i<elements.length;i++){
            element[i] = elements[i][col];
        }
        return new Vector(element);
    }
    public Element[] getRow(int row) {
        Element[] element = new Element[getNumberOfCols()];
        for (int i=0;i<getNumberOfCols();i++){
            element[i] = elements[row][i];
        }
        return element;
    }

    public Matrix add(final Matrix v) {
        final int m = getNumberOfRows();
        final int n = getNumberOfCols();
        if (v.getNumberOfRows() != n) {
            throw new IllegalArgumentException("Illegal matrix dimensions.");
        }
        Element[][] elements = new Element[m][n];
        for (int i = 0; i < m; i++) {
            for (int j = 0; j < n; j++) {
                elements[i][j] = this.elements[i][j].add(v.elements[i][j]).getImmutable();

            }
        }
        return new Matrix(elements);
    }

    @Override
    public boolean equals(final Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        final Matrix matrix = (Matrix) o;
        return Arrays.deepEquals(elements, matrix.elements);
    }

    @Override
    public int hashCode() {
        return Arrays.deepHashCode(elements);
    }

    @Override
    public String toString() {
        return "Matrix{" +
                "elements=" + Arrays.deepToString(elements) +
                '}';
    }
}
